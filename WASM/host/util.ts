// Small helpers shared across the runtime host. No dependencies.
import type { EngineInstance } from "./engine-realm.js";

/** A value representable by the manifest's signed JSON encoding. App configuration is
 *  schema-free here: its shape and meaning belong to the bundle that reads it. */
export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

const HEX_BYTE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

/** One TextEncoder/TextDecoder for the whole host. Both are stateless and present on every
 *  target (the native shell polyfills them, host/native-polyfills.ts). */
export const enc = new TextEncoder();
export const dec = new TextDecoder();

/** The shared empty answer; nothing writes into a zero-length array. */
export const EMPTY = new Uint8Array(0);

/** The seam's one-byte yes and no. */
export const ONE = new Uint8Array([1]);
export const ZERO = new Uint8Array([0]);

/** Who a realm is entered for: the envelope's first byte, `[kind u8][caller 32]`,
 *  which only the host writes (§12.2). */
export const CALLER_HOST = 0;
/** A peer, through the slot's `protocols` claim; the caller is the key the occupant
 *  attributed. */
export const CALLER_PEER = 1;
/** An app on this node, through the slot's `services` claim; the caller is its app id. */
export const CALLER_APP = 2;

/** The host's own caller, as the envelope starts: kind 0, then 32 zero bytes, which no app
 *  label derives. */
export const HOST_CALLER = new Uint8Array(33);

/** Bytes as one buffer, or as parts that go back to back: a realm copies parts in one by
 *  one (engine-realm.ts `stage`), so whoever frames bytes need not concatenate them. */
export type Parts = Uint8Array | readonly Uint8Array[];

/** `length` bytes at `ptr` in an engine instance's memory, which a platform that can hand
 *  the host no view of it (`EngineTable.engineLends`) takes in place of bytes in any call. A
 *  realm lends a large payload this way, so what a handler only passes on never leaves it.
 *  Good until the instance next runs, as a view is. */
export class Lent {
  constructor(readonly engine: number, readonly ptr: number, readonly length: number,
    private readonly mem: Pick<EngineInstance, "read">) {}
  subarray(from: number, to = this.length): Lent {
    return new Lent(this.engine, this.ptr + from, to - from, this.mem);
  }
  /** A copy, for what the host reads itself. */
  slice(from = 0, to = this.length): Uint8Array {
    return this.mem.read(this.ptr + from, to - from);
  }
}
/** Bytes to read or pass on before the call that brought them returns. */
export type Window = Uint8Array | Lent;
/** Bytes a handler reads itself: a lent window's, copied out. */
export const held = (w: Window): Uint8Array => (w instanceof Lent ? w.slice() : w);

/** Where a handler writes its answer in the realm that asked: `head`, then a window of
 *  `len` bytes for the rest. A later call takes the place of an earlier one. */
export type Into = (len: number, head?: Uint8Array) => Lent;

/** A platform answer that may come now or later. */
export type Maybe<T> = T | Promise<T>;
/** Bytes a platform hands over; either form is the receiver's to keep. */
export type Bytes = ArrayBuffer | Uint8Array;
/** Bytes as a Uint8Array, without a copy when they already are one. */
export const u8 = (b: Bytes): Uint8Array => (b instanceof Uint8Array ? b : new Uint8Array(b));

/** A byte-to-digit-pair table, appended four bytes at a time. This formats every peer id,
 *  block id and key the runtime prints, and on native it runs in QuickJS, where the cost
 *  per append dominates; this shape measured fastest on both engines. The tail loop
 *  handles lengths that are not a multiple of four. */
export function toHex(b: Uint8Array): string {
  let out = "", i = 0;
  for (; i + 4 <= b.length; i += 4)
    out += HEX_BYTE[b[i]] + HEX_BYTE[b[i + 1]] + HEX_BYTE[b[i + 2]] + HEX_BYTE[b[i + 3]];
  for (; i < b.length; i++) out += HEX_BYTE[b[i]];
  return out;
}

/** Nibble value plus one per ASCII code, so both 0 and the `undefined` an out-of-range
 *  character reads as mean "not a hex digit". A table instead of `parseInt` over a
 *  two-character slice, which allocates a string per byte; this decodes every peer id,
 *  key and secret the runtime handles. */
const NIBBLE = (() => {
  const t = new Uint8Array(128);
  for (let i = 0; i < 16; i++) {
    t["0123456789abcdef".charCodeAt(i)] = i + 1;
    t["0123456789ABCDEF".charCodeAt(i)] = i + 1;
  }
  return t;
})();

export function fromHex(hex: string): Uint8Array {
  const n = hex.length >> 1, out = new Uint8Array(n);
  // A second cursor instead of multiplying the index by two: in QuickJS on native, that
  // saves ~15%.
  for (let i = 0, j = 0; i < n; i++, j += 2) {
    const hi = NIBBLE[hex.charCodeAt(j)], lo = NIBBLE[hex.charCodeAt(j + 1)];
    out[i] = hi && lo ? ((hi - 1) << 4) | (lo - 1) : 0;
  }
  return out;
}

/** 32 bytes as hex, in either case: the format of every key, author id and secret an
 *  operator types. A caller that keeps the string lowercases it. Validate before
 *  `fromHex`, which maps a non-hex pair to 0 and so turns a typo into plausible bytes. */
const HEX64 = /^[0-9a-fA-F]{64}$/;
export function isHex64(s: string): boolean {
  return HEX64.test(s);
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function writeU32BE(out: Uint8Array, offset: number, value: number): void {
  out[offset] = (value >>> 24) & 0xff;
  out[offset + 1] = (value >>> 16) & 0xff;
  out[offset + 2] = (value >>> 8) & 0xff;
  out[offset + 3] = value & 0xff;
}

export function readU32BE(buf: Uint8Array, offset: number): number {
  return ((buf[offset] << 24) | (buf[offset + 1] << 16) |
          (buf[offset + 2] << 8) | buf[offset + 3]) >>> 0;
}

/** Whether a parsed value is an object with keys, not an array or null: the shape every
 *  JSON document the host reads has at its root. */
export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function errMessage(e: unknown): string {
  const m = (e as Error | null)?.message;
  return m == null ? String(e) : String(m);
}

/** A queue with O(1) pop: a head index into a plain array, with the consumed prefix
 *  dropped once it outnumbers the live entries.
 *
 *  `Array.prototype.shift` moves every remaining element, so draining a full queue costs
 *  O(n²), and the queues here are bounded, so that cost lands exactly when they are full.
 *  The transport guest takes it by source (bundle-author.ts `guestOpFraming`), so it must
 *  reference nothing outside itself. */
export class Fifo<T> {
  private items: T[] = [];
  private head = 0;

  /** Live entries; `items.length` also counts the consumed prefix. */
  get size(): number { return this.items.length - this.head; }

  push(v: T): void { this.items.push(v); }

  /** The i-th live entry, oldest first. Callers keep `i` below `size`; past it reads
   *  undefined. */
  at(i: number): T { return this.items[this.head + i]; }

  shift(): T | undefined {
    if (this.head >= this.items.length) return undefined;
    const v = this.items[this.head];
    this.drop(1);
    return v;
  }

  /** Discard the oldest `n`, for a caller that scanned a prefix first. Slots are cleared
   *  so consumed entries are not kept alive until the next compaction. */
  drop(n: number): void {
    const end = Math.min(this.head + n, this.items.length);
    while (this.head < end) this.items[this.head++] = undefined as unknown as T;
    if (this.head >= 8 && this.head * 2 >= this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
  }

  clear(): void { this.items = []; this.head = 0; }
}
