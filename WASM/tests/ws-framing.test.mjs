// Unit tests for the RFC 6455 state machine in transport/src/framing.js (`WsFramer`):
// fragment reassembly, control-frame interleaving, the pre-auth frame cap, and the
// read/write serialization `push`/`enqueue` provide over async module calls.
// transport.test.mjs covers the stateless per-frame codec; this file covers state carried
// across calls.
//
// `WsFramer` is guest code without a module boundary: it shares a scope with util.js
// (transport/src/util.js), with the op-frame prelude injected as the build does, and reads `host`, `N_WS`, `maxFrameBytes` and `randomBytes` as
// free variables normally supplied by ake.js and the realm. This loads the real util.js
// and framing.js source into a vm context and supplies just those four names, with
// `host.call` bridged to the real ws.wasm, so a change to either file shows up here.
import vm from "node:vm";
import { randomBytes as nodeRandomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { testkit } from "./testkit.mjs";
import { guestOpFraming } from "./fixtures.mjs";

const { ok, assertEqual, note, summary } = testkit({ verbose: false });

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

// ── the real ws.wasm, called as framing.js's `wsCall` does: raw request in, unparsed
// response out (status byte included), since framing.js reads the status itself. ────
const wasmBytes = new Uint8Array(readFileSync(join(root, "build/ws.wasm")));
const wsInst = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {
  env: { abort: () => { throw new Error("ws.wasm abort"); }, seed: () => Date.now(), trace: () => {} },
});
const wsScratch = wsInst.exports.scratch.value;
function wsRawCall(req) {
  new Uint8Array(wsInst.exports.memory.buffer, wsScratch, req.length).set(req);
  const len = wsInst.exports.handle(req.length);
  if (len <= 0) return new Uint8Array(0);
  return new Uint8Array(wsInst.exports.memory.buffer, wsScratch, len).slice();
}

/** Decode one whole frame by hand, independent of the framing code under test: the oracle
 *  for what a captured `put` sink received. Null when the mask bit is not the expected one. */
function decodeFrame(frame, expectMasked) {
  if (((frame[1] & 0x80) !== 0) !== expectMasked) return null;
  let len = frame[1] & 0x7f, at = 2;
  if (len === 126) { len = (frame[2] << 8) | frame[3]; at = 4; }
  else if (len === 127) { len = ((frame[6] << 24) | (frame[7] << 16) | (frame[8] << 8) | frame[9]) >>> 0; at = 10; }
  const key = expectMasked ? frame.subarray(at, at + 4) : null;
  if (key) at += 4;
  const payload = frame.slice(at, at + len);
  if (key) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
  }
  return { fin: (frame[0] & 0x80) !== 0, opcode: frame[0] & 0x0f, payload };
}

// ── the real WsFramer, in the same lexical scope util.js gives it in production ──
const TEST_MAX_FRAME_BYTES = 1 << 20; // the post-`raiseCap` ceiling; distinct from the 8 KiB pre-auth one

const guestSrc =
  readFileSync(join(root, "transport/src/util.js"), "utf8").replace("/* @seedkernel-op-frame */", guestOpFraming()) + "\n" +
  readFileSync(join(root, "transport/src/framing.js"), "utf8") + "\n" +
  `globalThis.__wsTestExports = {
    WsFramer, Pieces, MERGE_BELOW, LengthFramer,
    WS_OP_CONT, WS_OP_BINARY, WS_OP_CLOSE, WS_OP_PING, WS_OP_PONG,
    MAX_HANDSHAKE_FRAME_BYTES, MAX_WS_HANDSHAKE, headerValue,
  };`;

/** How many times a sandbox's framers have asked the host for entropy, and called ws.wasm. */
let entropyDraws = 0;
let moduleCalls = 0;

function newSandbox(arrayType = Uint8Array) {
  const sandbox = {
    Uint8Array: arrayType, TextEncoder, TextDecoder, Promise, RegExp, console,
    host: { call: (id, req) => {
      if (id !== "ws") throw new Error(`ws-framing harness: unexpected host.call id ${id}`);
      moduleCalls++;
      // The realm lays a call's parts back to back (realm.c).
      return Promise.resolve(wsRawCall(Array.isArray(req) ? concat(req) : req));
    } },
    N_WS: "ws",
    maxFrameBytes: TEST_MAX_FRAME_BYTES,
    randomBytes: async (n) => { entropyDraws++; return nodeRandomBytes(n); },
  };
  vm.createContext(sandbox);
  new vm.Script(guestSrc, { filename: "ws-framing-harness.js" }).runInContext(sandbox);
  return sandbox.__wsTestExports;
}

const WS = newSandbox();

/** A `WsFramer` plus the bytes it wrote, in write order, each write whole. */
function makeFramer(client, authority = "") {
  const outbox = [];
  const framer = new WS.WsFramer((bytes, tail) => { outbox.push(tail ? concat([bytes, tail]) : bytes); return true; }, client, authority);
  return { framer, outbox };
}

/** Make raw, correctly masked client frames. Only a frame source: this instance's own
 *  handshake (`prepared`) is written first, and `.frame()` answers only its own write. */
function frameFactory() {
  const { framer, outbox } = makeFramer(true);
  return {
    async frame(opcode, payload) {
      await framer.prepared;
      await framer.write(opcode, payload);
      return outbox.pop();
    },
  };
}

/** Force a fragment start (`wsFrame` always sets FIN=1); flipping the bit after encoding
 *  is safe because masking only XORs the payload. */
function withFin(frame, fin) {
  const b = frame.slice();
  b[0] = (b[0] & 0x7f) | (fin ? 0x80 : 0);
  return b;
}

function concat(parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** A fresh, already-upgraded server framer: the role that reads a stranger's masked
 *  frames over a live connection, or with `raised` those of a peer that has proved itself. */
async function serverAfterUpgrade(raised = false) {
  const { framer, outbox } = makeFramer(false);
  const enc = new TextEncoder();
  const head = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
  const delivered = [];
  const opened = await framer.push(enc.encode(head), (p) => delivered.push(p));
  ok(opened === true, "handshake head alone: push resolves true (more may come)");
  ok(outbox.length === 1 && /^HTTP\/1\.1 101/.test(new TextDecoder().decode(outbox[0])), "server answered the upgrade");
  delivered.length = 0;
  outbox.length = 0; // the upgrade response itself is not part of what a test below is checking
  if (raised) framer.raiseCap();
  return { framer, outbox, delivered };
}

async function run() {
  {
    // Complete control-sized TCP frames should allocate in proportion to their bytes,
    // not a multi-KiB accumulation window per read. Count actual typed-array storage.
    let allocated = 0;
    class CountedBytes extends Uint8Array {
      constructor(...args) {
        super(...args);
        if (typeof args[0] === "number") allocated += args[0];
      }
    }
    const F = newSandbox(CountedBytes);
    const framer = new F.LengthFramer(() => {});
    const frame = new Uint8Array(68).fill(42);
    new DataView(frame.buffer).setUint32(0, 64);
    const delivered = [];
    allocated = 0;
    for (let i = 0; i < 32; i++) ok(framer.push(frame, (p) => delivered.push(p)), "small complete length frame accepted");
    ok(allocated <= 2 * frame.length * 32, "complete small frames allocate at most twice their wire bytes");
    ok(delivered.length === 32 && delivered.every((p) => bytesEq(p, frame.subarray(4))), "small frames deliver intact");
    ok(delivered.every((p) => p.buffer === frame.buffer), "a frame inside one read is delivered as a view of it, not a copy");
  }
  {
    // A borrowed small view may have spare capacity containing someone else's bytes.
    // Appending must never treat that capacity as the framer's accumulator.
    const backing = Uint8Array.from({ length: 100 }, (_, i) => i);
    const before = backing.slice();
    const parts = new WS.Pieces(WS.MERGE_BELOW);
    parts.push(backing.subarray(5, 12));
    parts.push(Uint8Array.of(200, 201));
    ok(bytesEq(backing, before), "merging small slices never overwrites borrowed backing storage");
    const first = parts.take(3);
    parts.push(backing.subarray(20, 24));
    ok(bytesEq(first, before.subarray(5, 8)), "partial consumption returns the right prefix");
    ok(bytesEq(parts.take(parts.bytes), concat([before.subarray(8, 12), Uint8Array.of(200, 201), before.subarray(20, 24)])),
      "append after partial consumption preserves the remaining bytes");
  }
  const client = frameFactory();
  const payload = (n, seed = 0) => Uint8Array.from({ length: n }, (_, i) => (i + seed) & 0xff);

  {
    // A client masks every frame under its own key, and the keys come out of one block of
    // host entropy at a time: asking the host for four bytes per frame is a round trip
    // that costs more than framing it.
    const before = entropyDraws;
    const keys = new Set();
    for (let i = 0; i < 64; i++) {
      const frame = await client.frame(WS.WS_OP_BINARY, payload(8, i));
      keys.add(frame.slice(2, 6).join()); // [FIN|opcode][MASK|len7][key 4][payload]
    }
    ok(entropyDraws - before <= 1, `64 client frames asked for entropy ${entropyDraws - before} time(s), want at most one`);
    ok(keys.size === 64, "and each frame still has a key of its own");
  }

  // ── a stranger's frames ───────────────────────────────────────────────────────────────

  {
    // A message before the cap is raised is one whole binary frame. A ping or a fragment is
    // no message to refuse, so a read full of them would cost a module call each, and a
    // stranger could hold the realm with a few bytes a frame.
    const none = new Uint8Array(0);
    const kinds = {
      ping: await client.frame(WS.WS_OP_PING, none),
      pong: await client.frame(WS.WS_OP_PONG, none),
      fragment: withFin(await client.frame(WS.WS_OP_BINARY, none), false),
      continuation: withFin(await client.frame(WS.WS_OP_CONT, none), false),
    };
    for (const [kind, frame] of Object.entries(kinds)) {
      const { framer, outbox, delivered } = await serverAfterUpgrade();
      const before = moduleCalls;
      const r = await framer.push(concat(Array(1000).fill(frame)), (p) => delivered.push(p));
      ok(r === false && delivered.length === 0, `a stranger's ${kind} is refused`);
      ok(moduleCalls === before && outbox.length === 0, `and a thousand cost no module call and no answer (${moduleCalls - before} calls)`);
    }
  }

  {
    // Fragments are gathered as they come, so what a message holds is its bytes: empty ones
    // hold nothing, and thousands of tiny ones are no pile of objects under the byte cap.
    const { framer, delivered } = await serverAfterUpgrade(true);
    const cont = async (body, fin) => withFin(await client.frame(WS.WS_OP_CONT, body), fin);
    const empty = await cont(new Uint8Array(0), false), tiny = await cont(payload(1, 5), false);
    const start = withFin(await client.frame(WS.WS_OP_BINARY, payload(3)), false);
    const before = moduleCalls;
    let r = await framer.push(concat([start, ...Array(2000).fill(empty), ...Array(2000).fill(tiny)]), (p) => delivered.push(p));
    ok(r === true && framer.more && moduleCalls - before === 64, `one push reads 64 frames of 4,001 and says there are more (${moduleCalls - before})`);
    while (framer.more) r = await framer.push(new Uint8Array(0), (p) => delivered.push(p));
    ok(r === true && framer.frags.list.length === 1 && framer.frags.bytes === 2003,
      `4,000 empty and one-byte fragments are held as one piece, got ${framer.frags.list.length}`);
    await framer.push(await cont(payload(2, 7), true), (p) => delivered.push(p));
    ok(delivered.length === 1 && bytesEq(delivered[0], concat([payload(3), new Uint8Array(2000).fill(5), payload(2, 7)])),
      "and make the message they were cut from");
  }

  // ── structured frame sequences ────────────────────────────────────────────────────────

  {
    const { framer, delivered } = await serverAfterUpgrade(true);
    const a = payload(50, 1), b = payload(60, 2);
    const part1 = withFin(await client.frame(WS.WS_OP_BINARY, a), false);
    const part2 = await client.frame(WS.WS_OP_CONT, b); // CONT is always the final fragment here, fin=1 already
    const r = await framer.push(concat([part1, part2]), (p) => delivered.push(p));
    ok(r === true, "fragmented binary + continuation: link stays open");
    ok(delivered.length === 1 && bytesEq(delivered[0], concat([a, b])), "reassembled payload is fragment 1 || fragment 2");
  }

  {
    const { framer, outbox, delivered } = await serverAfterUpgrade(true);
    const a = payload(20, 3), b = payload(20, 4), pingBody = payload(5, 9);
    const part1 = withFin(await client.frame(WS.WS_OP_BINARY, a), false);
    const ping = await client.frame(WS.WS_OP_PING, pingBody);
    const part2 = await client.frame(WS.WS_OP_CONT, b);
    const r = await framer.push(concat([part1, ping, part2]), (p) => delivered.push(p));
    ok(r === true, "ping between fragments: link stays open");
    const pong = decodeFrame(outbox[0], false);
    ok(pong && pong.opcode === WS.WS_OP_PONG && bytesEq(pong.payload, pingBody), "the ping was answered with a matching pong, mid-fragmentation");
    ok(delivered.length === 1 && bytesEq(delivered[0], concat([a, b])), "fragmentation still reassembled correctly around the ping");
  }

  {
    // The client end of a link a server keeps alive, as a relay does with empty pings. A
    // client reads unmasked frames straight off its buffer, where an empty payload is the
    // edge: a pong that failed to build lost every relay link at its first heartbeat.
    const { framer, outbox } = makeFramer(true, "relay:1");
    await framer.prepared;
    outbox.length = 0;
    framer.open = true;
    framer.opened.resolve();
    for (const body of [new Uint8Array(0), payload(3, 7)]) {
      const r = await framer.push(Uint8Array.of(0x80 | WS.WS_OP_PING, body.length, ...body), () => {});
      await framer.writes;
      const pong = outbox.length === 1 ? decodeFrame(outbox.pop(), true) : null;
      ok(r === true && pong?.opcode === WS.WS_OP_PONG && bytesEq(pong.payload, body),
        `a client answers a server's ${body.length}-byte ping with a masked pong and stays open`);
    }
  }

  {
    const { framer, delivered } = await serverAfterUpgrade(true);
    const orphan = await client.frame(WS.WS_OP_CONT, payload(10));
    const r = await framer.push(orphan, (p) => delivered.push(p));
    ok(r === false, "an orphan continuation frame closes the link");
    ok(delivered.length === 0, "nothing was delivered for it");
  }

  {
    // A second data frame preempting an open fragment, both as another fragment start
    // (fin=false) and as a whole message (fin=true); RFC 6455 §5.4 forbids either.
    for (const secondFin of [false, true]) {
      const { framer, delivered } = await serverAfterUpgrade(true);
      const part1 = withFin(await client.frame(WS.WS_OP_BINARY, payload(10)), false);
      const secondRaw = await client.frame(WS.WS_OP_BINARY, payload(10, 5));
      const second = withFin(secondRaw, secondFin);
      const r = await framer.push(concat([part1, second]), (p) => delivered.push(p));
      ok(r === false, `a second data frame (fin=${secondFin}) during fragmentation closes the link`);
      ok(delivered.length === 0, "the in-flight fragment was never delivered");
    }
  }

  {
    // Each fits the cap, but their sum crosses it once reassembled: the cumulative check,
    // not the per-frame one.
    const { framer, delivered } = await serverAfterUpgrade(true);
    const half = TEST_MAX_FRAME_BYTES / 2 + 100;
    const part1 = withFin(await client.frame(WS.WS_OP_BINARY, payload(half, 1)), false);
    const part2 = await client.frame(WS.WS_OP_CONT, payload(half, 2));
    const r = await framer.push(concat([part1, part2]), (p) => delivered.push(p));
    ok(r === false, `two ${half}-byte fragments (sum > ${TEST_MAX_FRAME_BYTES}) close the link even though neither frame alone does`);
    ok(delivered.length === 0, "the over-cap message was never delivered");
  }

  // ── exact boundaries ──────────────────────────────────────────────────────────────────

  for (const n of [125, 126, 65535, 65536]) {
    const { framer, delivered } = await serverAfterUpgrade();
    framer.raiseCap(); // the 65535/65536 cases exceed the 8 KiB pre-auth cap; this is a post-auth boundary
    const frame = await client.frame(WS.WS_OP_BINARY, payload(n, 7));
    // Dribble the frame in two pieces split exactly one byte into the length field, so the
    // header-not-yet-buffered path (`frameLength()` returning -1) is hit at the boundary
    // itself, not just well clear of it.
    const cut = Math.min(3, frame.length - 1);
    const r1 = await framer.push(frame.subarray(0, cut), (p) => delivered.push(p));
    ok(r1 === true, `${n}-byte payload: a partial header waits rather than erroring`);
    const r2 = await framer.push(frame.subarray(cut), (p) => delivered.push(p));
    ok(r2 === true && delivered.length === 1 && delivered[0].length === n, `${n}-byte payload round-trips whole, split across the length-field boundary`);
  }

  // The cap is on the payload, as every codec's is on its message: the header and mask
  // are this codec's own bytes, and a record exactly at the cap must get through. At the
  // cap passes and one byte over closes the link, both before authentication and after
  // the cap is raised, where a max-size record's masked frame is 14 bytes over on the wire.
  for (const raised of [false, true]) {
    const cap = raised ? TEST_MAX_FRAME_BYTES : WS.MAX_HANDSHAKE_FRAME_BYTES;
    for (const [len, accepted] of [[cap, true], [cap + 1, false]]) {
      const { framer, delivered } = await serverAfterUpgrade();
      if (raised) framer.raiseCap();
      const frame = await client.frame(WS.WS_OP_BINARY, payload(len));
      const r = await framer.push(frame, (p) => delivered.push(p));
      const held = accepted
        ? r === true && delivered.length === 1 && delivered[0].length === len
        : r === false && delivered.length === 0;
      ok(held, `a ${len}-byte payload (${frame.length} on the wire) against the ${raised ? "raised" : "pre-auth"} cap of ${cap} is ${accepted ? "accepted" : "refused"}`);
    }
  }

  {
    // The cap rises when the handling of a delivery has finished (ake.js `becomeAuthed`),
    // not when the message is handed over, so a full-size record in the same read as msg3
    // must be measured after that, against the raised cap. The step here finishes on a
    // later turn, as the real one's host calls do.
    const raisingStep = (framer, delivered) => (p) => {
      delivered.push(p);
      if (delivered.length === 1) return new Promise((r) => setTimeout(r, 5)).then(() => framer.raiseCap());
    };
    const big = 64 * 1024;
    {
      const framer = new WS.LengthFramer(() => {});
      const lengthFrame = (body) => concat([Uint8Array.of(0, 0, 0, 0), body]);
      const msg3 = lengthFrame(payload(120)), record = lengthFrame(payload(big));
      new DataView(msg3.buffer).setUint32(0, 120);
      new DataView(record.buffer).setUint32(0, big);
      const delivered = [];
      const r = await framer.push(concat([msg3, record]), raisingStep(framer, delivered));
      ok(r === true && delivered.length === 2 && delivered[1].length === big,
        "length framer: the record behind the cap-raising message is measured after its step");
    }
    {
      const { framer, delivered } = await serverAfterUpgrade();
      const msg3 = await client.frame(WS.WS_OP_BINARY, payload(120));
      const record = await client.frame(WS.WS_OP_BINARY, payload(big));
      const r = await framer.push(concat([msg3, record]), raisingStep(framer, delivered));
      ok(r === true && delivered.length === 2 && delivered[1].length === big,
        "ws framer: the record behind the cap-raising message is measured after its step");
    }
  }

  // ── the handshake head's own rolling scan (`WsFramer.scanHead`) ──────────────────────

  {
    // The terminator arriving one byte per push exercises the resumable scan: each push
    // only extends the rolling window and never rescans bytes an earlier push saw.
    const { framer, outbox } = makeFramer(false);
    const enc = new TextEncoder();
    const head = enc.encode("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let allTrue = true;
    for (let i = 0; i < head.length; i++) {
      const r = await framer.push(head.subarray(i, i + 1), () => {});
      if (r !== true) allTrue = false;
    }
    ok(allTrue, "a head dribbled one byte at a time never errors before the terminator lands");
    ok(outbox.length === 1 && /^HTTP\/1\.1 101/.test(new TextDecoder().decode(outbox[0])), "and the upgrade still completed, byte by byte");
  }

  {
    // The cap is exact: a head of MAX_WS_HANDSHAKE bytes (terminator included) is
    // accepted, one byte more is refused. Padded with a harmless header so the upgrade
    // really succeeds at the boundary.
    const enc = new TextEncoder();
    const headerBlock = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const padPrefix = "X-Pad: ", padSuffix = "\r\n\r\n"; // padSuffix carries the one blank-line terminator
    for (const total of [WS.MAX_WS_HANDSHAKE, WS.MAX_WS_HANDSHAKE + 1]) {
      const filler = total - headerBlock.length - padPrefix.length - padSuffix.length;
      const head = enc.encode(headerBlock + padPrefix + "x".repeat(filler) + padSuffix);
      assertEqual(head.length, total, "sanity: constructed head is exactly the intended length");
      const { framer, outbox } = makeFramer(false);
      const r = await framer.push(head, () => {});
      if (total === WS.MAX_WS_HANDSHAKE) {
        ok(r === true && outbox.length === 1, `a head totaling exactly MAX_WS_HANDSHAKE (${WS.MAX_WS_HANDSHAKE}) upgrades, not refused for size alone`);
      } else {
        ok(r === false, "a head one byte over MAX_WS_HANDSHAKE closes the link");
      }
    }
  }

  {
    // Header values: matched case-insensitively at a line start, spaces and tabs around
    // them dropped, a blank one passed over.
    const head = "GET / HTTP/1.1\r\nX-Sec-WebSocket-Key: no\r\nSec-WebSocket-Key:  \t \r\n" +
      "SEC-WEBSOCKET-KEY: \t a b \t\r\nSec-WebSocket-Key: later";
    assertEqual(WS.headerValue(head, "sec-websocket-key"), "a b", "the first non-blank value, trimmed, wherever the case");
    assertEqual(WS.headerValue(head, "sec-websocket-accept"), null, "an absent header is null");
    // A head's worth of spaces inside a value took a regex anchored at the end time
    // quadratic in them: hundreds of milliseconds per handshake at the head's ceiling.
    const spaced = "GET / HTTP/1.1\r\nSec-WebSocket-Key: a" + " ".repeat(WS.MAX_WS_HANDSHAKE) + "b";
    const t = performance.now();
    const v = WS.headerValue(spaced, "sec-websocket-key");
    const ms = performance.now() - t;
    ok(v.length === WS.MAX_WS_HANDSHAKE + 2 && ms < 50, `a value of ${WS.MAX_WS_HANDSHAKE} spaces reads in linear time (${ms.toFixed(1)} ms)`);
  }

  {
    // A single oversized chunk with no terminator must be refused without buffering all
    // of it first.
    const { framer } = makeFramer(false);
    const oversized = new Uint8Array(WS.MAX_WS_HANDSHAKE + 4096).fill(0x41); // no CRLFCRLF at all
    const r = await framer.push(oversized, () => {});
    ok(r === false, "one oversized chunk with no terminator is refused in a single push");
  }

  // ── read serialization: several pushes queued before any is awaited ─────────────────

  {
    const N = 8;
    const frames = [];
    for (let i = 0; i < N; i++) frames.push(await client.frame(WS.WS_OP_BINARY, payload(30 + i, i)));

    const seqDelivered = [];
    {
      const { framer } = await serverAfterUpgrade();
      for (const f of frames) await framer.push(f, (p) => seqDelivered.push(p));
    }

    const concDelivered = [];
    {
      const { framer } = await serverAfterUpgrade();
      // Start every push before awaiting any: the case `WsFramer.push`'s `this.reads`
      // chain makes safe, which a test that awaits each push never exercises.
      const pending = frames.map((f) => framer.push(f, (p) => concDelivered.push(p)));
      const results = await Promise.all(pending);
      ok(results.every((r) => r === true), "every queued push still resolved true");
    }

    ok(concDelivered.length === N, `all ${N} concurrently-queued pushes delivered`);
    ok(seqDelivered.length === concDelivered.length &&
      seqDelivered.every((p, i) => bytesEq(p, concDelivered[i])),
      "delivery order under unawaited concurrent pushes matches strictly sequential pushes");
  }

  {
    // Same property, but each frame arrives as several small unawaited chunks, testing
    // `Pieces` reassembly and the read chain together: a chunk boundary can land
    // mid-header or mid-payload of any frame while an earlier push is still parsing.
    const N = 6;
    const CHUNK = 7;
    const frames = [];
    for (let i = 0; i < N; i++) frames.push(await client.frame(WS.WS_OP_BINARY, payload(90 + i * 3, i + 1)));
    const whole = concat(frames);
    const chunks = [];
    for (let off = 0; off < whole.length; off += CHUNK) chunks.push(whole.subarray(off, off + CHUNK));

    const delivered = [];
    const { framer } = await serverAfterUpgrade();
    const pending = chunks.map((c) => framer.push(c, (p) => delivered.push(p)));
    const results = await Promise.all(pending);
    ok(results.every((r) => r === true), "every dribbled, unawaited chunk push resolved true");
    ok(delivered.length === N && frames.every((f, i) => {
      const want = decodeFrame(f, true);
      return bytesEq(delivered[i], want.payload);
    }), "dribbled-and-concurrent chunks still reassembled into the right frames, in order");
  }

  // ── write serialization: several enqueues queued before any is awaited ──────────────

  {
    const N = 8;
    // Server role: its constructor has no async handshake side effect of its own (unlike
    // the client role, whose `prepared` writes a GET request straight to `put`, outside the
    // `writes` chain), so `outbox` holds exactly what `enqueue` wrote, in the order it wrote.
    const { framer, outbox } = makeFramer(false);
    const payloads = Array.from({ length: N }, (_, i) => payload(15 + i, i + 100));
    const pending = payloads.map((p) => framer.enqueue(WS.WS_OP_BINARY, p));
    await Promise.all(pending);
    ok(outbox.length === N, `all ${N} concurrently-queued enqueues wrote a frame`);
    const decoded = outbox.map((f) => decodeFrame(f, false)); // server frames are unmasked
    ok(decoded.every((d, i) => d && bytesEq(d.payload, payloads[i])),
      "write order under unawaited concurrent enqueues matches call order, not module-call completion order");
  }

  summary("ws framing: fragmentation, cap, and read/write serialization");
}

function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

await run();
