// Named-op envelope for the host's raw-link event ABI, and optional application framing.
// Event names live in host/domains.ts; their byte layouts are in §12.2.
// bundle-author.ts's `guestOpFraming` serializes `readOp` and `writeOp` into import-free
// guests, and the transport build injects that source before signing, so they must
// reference nothing outside themselves, not even this file's imports. The type system
// cannot check that; `testGeneratedOpFrame` (tests/bundle-install.test.mjs) runs the
// emitted source to catch a free variable, so a new code path here needs a case there.
import { writeU32BE, readU32BE, enc, EMPTY } from "./util.js";

/** Split a realm argument as the host frames it: `[kind u8][caller 32][body ...]` (§12.3).
 *  `kind` is 0 for the host itself (its id is 32 zero bytes), 1 for a peer through a
 *  `protocols` claim (its id is the key the occupant attributed), 2 for an app on this node
 *  through a `services` claim (its id is the app's). For host-side readers of a realm's
 *  input, such as a stand-in realm in a test. A guest never sees the envelope: the preamble
 *  hands each kind to its own entrypoint (guest-seam.ts). */
export function callerOf(arg: Uint8Array): {
  kind: number; fromHost: boolean; fromPeer: boolean; fromApp: boolean; caller: Uint8Array; body: Uint8Array;
} {
  const kind = arg[0];
  return {
    kind, fromHost: kind === 0, fromPeer: kind === 1, fromApp: kind === 2,
    caller: arg.subarray(1, 33), body: arg.subarray(33),
  };
}

/** Read `[opLen u8][op ascii][args ...]`: required for link events, optional for apps. */
export function readOp(body: Uint8Array): { op: string; args: Uint8Array } {
  const n = body.length > 0 ? body[0] : -1;
  if (n < 0 || body.length < 1 + n) throw new Error("op-frame: malformed op envelope");
  // One call: a concatenation per byte costs several times more on QuickJS.
  const op = String.fromCharCode.apply(null, body.subarray(1, 1 + n) as unknown as number[]);
  return { op, args: body.subarray(1 + n) };
}

/** Write `[opLen u8][op ascii][args ...]`: required for link events, optional for apps. */
export function writeOp(op: string, args: Uint8Array): Uint8Array {
  if (op.length < 1 || op.length > 255)
    throw new Error(`op-frame: op name ${JSON.stringify(op)} must be 1..255 bytes`);
  const out = new Uint8Array(1 + op.length + args.length);
  out[0] = op.length;
  for (let i = 0; i < op.length; i++) {
    const c = op.charCodeAt(i);
    if (c > 0x7f) throw new Error(`op-frame: op name ${JSON.stringify(op)} must be ASCII`);
    out[1 + i] = c;
  }
  out.set(args, 1 + op.length);
  return out;
}

// ── op arguments ──────────────────────────────────────────────────────────────
//
// The op's fields after the envelope, in the order the op defines. The reading side is
// `Reader` (transport/src/util.js); a field written here and not read there misaligns
// everything after it. Used by the socket driver and by anyone building an op for
// `Shell.call`, so both use one encoder.

/** Cached `[opLen u8][op]`, which would otherwise be rebuilt per socket read. Sharing is
 *  safe since nothing mutates a header. */
const OP_HEADERS = new Map<string, Uint8Array>();
function opHeader(op: string): Uint8Array {
  let h = OP_HEADERS.get(op);
  if (h === undefined) {
    h = writeOp(op, EMPTY);
    OP_HEADERS.set(op, h);
  }
  return h;
}

/** Every one-byte field, shared for the same reason. */
const BYTES = Array.from({ length: 256 }, (_, v) => Uint8Array.of(v));

/** One op's payload, or with no op named, bare fields (a host call's answer, a signed
 *  body). The op is named in the constructor so `build()` writes the whole envelope,
 *  attribution prefix included, in one pass instead of copying the payload again behind a
 *  header. */
export class OpArgs {
  private readonly parts: Uint8Array[] = [];
  private len = 0;
  constructor(readonly op = "") {
    if (op !== "") this.bytes(opHeader(op));
  }
  u8(v: number): this { return this.bytes(BYTES[v & 255]); }
  u16(v: number): this { return this.bytes(Uint8Array.of(v >> 8, v & 255)); }
  u32(v: number): this {
    const b = new Uint8Array(4);
    writeU32BE(b, 0, v);
    return this.bytes(b);
  }
  /** `[len u32 BE][bytes]`; an empty blob is length 0. */
  blob(b: Uint8Array): this { return this.u32(b.length).bytes(b); }
  /** A UTF-8 string as a blob. */
  text(s: string): this { return this.blob(enc.encode(s)); }
  /** Bytes as they are, with no length: a trailing field. */
  bytes(b: Uint8Array): this {
    this.parts.push(b);
    this.len += b.length;
    return this;
  }
  /** The whole thing as one buffer. `prefix` (the host's caller, `[kind u8][id 32]`) is written in
   *  front of the envelope, so a socket read is copied once here instead of again when a
   *  prefix is added later. */
  build(prefix?: Uint8Array): Uint8Array {
    const head = prefix ? prefix.length : 0;
    const out = new Uint8Array(head + this.len);
    if (prefix) out.set(prefix, 0);
    let off = head;
    for (const p of this.parts) { out.set(p, off); off += p.length; }
    return out;
  }
  /** As `build`, but as a realm's parts with the last field left out of the copy, so a
   *  socket read goes into the realm as it came. */
  split(prefix?: Uint8Array): Uint8Array[] {
    const last = this.parts.pop();
    if (last === undefined) return [this.build(prefix)];
    this.len -= last.length;
    return [this.build(prefix), last];
  }
}

/** The protocol id the transport's `send` op sends under, read off a `host.call` body, or
 *  `null` for any other op. The layout is the one `OpArgs` writes and the transport's
 *  `Reader` reads: `[noReply u8][to blob][proto blob][payload blob]`. A `send` whose `to`
 *  or `proto` does not lie within the body throws; the payload is the transport's to read.
 *  A byte is a character: a claim is ASCII, so a byte that is not one never equals any
 *  claim. */
export function sendProtocol(body: Uint8Array): string | null {
  const { op, args } = readOp(body);
  if (op !== "send") return null;
  const blobEnd = (at: number): number => {
    if (at + 4 > args.length || at + 4 + readU32BE(args, at) > args.length) throw new Error("op-frame: malformed send");
    return at + 4 + readU32BE(args, at);
  };
  const at = blobEnd(1);                          // [noReply u8][to]
  return String.fromCharCode.apply(null, args.subarray(at + 4, blobEnd(at)) as unknown as number[]);
}
