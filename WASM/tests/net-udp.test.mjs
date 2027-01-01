// The UDP path (§12.7): the transport's own (transport/src/udp.js, quic.js), which finds a
// path between two of the host's datagram sockets and runs a reliable stream over it, and
// the host's side, which lends the occupant the sockets and nothing more
// (services/link.ts). The stream and the punch run here as the transport's two parts
// in a realm of their own, over the host's real datagram service, on an in-memory fabric
// that loses, repeats and reorders, or on real UDP on this machine; the transport's move
// to a UDP path runs whole nodes, with the in-process relay (fake-relay.mjs) for
// signaling. Run after `npm run build`.

import vm from "node:vm";
import { createSocket } from "node:dgram";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { importBuilt, testkit } from "./testkit.mjs";
import { FakeRelay, joinRelay, relayLink, relayUrl } from "./fake-relay.mjs";
import { callerOf, joined } from "./bytes.mjs";
import {
  makeTransportHost, until, linkedPeers, routes, sortedIdentities, transportOp, OpArgs, PROTO, generateKeyPair,
  generatorRequest, TransportHost, LoopbackChannels,
} from "./transport-harness.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const imp = importBuilt(root);
const { nodeRawDatagrams } = await imp("build/services/datagrams-node.js");
const { forEachDatagram, ipv6Bytes } = await imp("build/services/datagrams-node.js");
const { guestOpFraming } = await imp("build/scripts/bundle-author.js");
const { RTC_TAG } = await imp("build/services/net-rtc.js");
const { combineChannels } = await imp("build/services/socket-seam.js");
const { hostCryptoImports } = await imp("build/host/module-table.js");
const { readOp } = await imp("build/host/op-frame.js");
const { MAX_LINK_READ_BYTES } = await imp("build/services/net-limits.js");
const { randomBytes } = nodeCrypto;

const { test, assert, summary } = testkit();
const enc = new TextEncoder();
const settle = (ms = 50) => new Promise((r) => setTimeout(r, ms));
const CREDIT = 1 << 20, MAX_READ = 256 * 1024;
const sha256 = (...parts) => nodeCrypto.createHash("sha256").update(Buffer.concat(parts)).digest();

/** The negotiation id both ends of a test's negotiation share (direct.js `sid`), and the
 *  values it gives their probes (udp.js): the offering end's first 8 bytes, then the
 *  answering end's. */
const SID = Buffer.alloc(32, 5);
const VALUES = sha256(SID, Buffer.from("seedkernel-udp-punch-v1\0"));

// ── the transport's UDP parts, in a realm of their own ───────────────────────

/** The parts as the bundle assembles them (scripts/guest-source.mjs), and what the rest of
 *  the transport gives them: the wake and retried calls (core.js), entropy (ake.js), the negotiation tags
 *  (direct.js) and the `datagrams` event. */
const UDP_SOURCE = ["util.js", "addr.js", "quic.js", "udp.js"]
  .map((f) => readFileSync(join(root, "transport", "src", f), "utf8")).join("\n")
  .replace("/* @seedkernel-op-frame */", guestOpFraming()) + `
const host = __host;
const RTC_OFFER = 0x6f, RTC_ANSWER = 0x61, RTC_CANDIDATE = 0x63;
const now = () => performance.now();
let wakeAt = Infinity, wakeTimer;
function wakeBy(at) {
  if (at >= wakeAt) return;
  wakeAt = at;
  clearTimeout(wakeTimer);
  wakeTimer = setTimeout(() => { wakeAt = Infinity; wakeBy(udp.onWake(now())); }, Math.max(0, at - now()));
}
function dueIn(ms) { const at = now() + ms; wakeBy(at); return at; }
function callRetried(name, bytes) { void host.call(name, bytes).catch(() => {}); }
function randomBytes(n) { return host.call("crypto/random", argU32(n)); }
function hash(...parts) { return host.call("crypto/sha256", parts); }
const udp = new Udp();
globalThis.__handle = (input) => {
  const { op, args } = readOp(input.subarray(33)); // after the host's [kind][caller 32]
  if (op === "datagrams") udp.onDatagrams(new Reader(args));
  return Promise.resolve(EMPTY);
};
globalThis.__open = (offer, iceServers, sid) => udp.open(offer, iceServers, sid);
globalThis.__stop = () => { clearTimeout(wakeTimer); for (const n of [...udp.live]) n.close(); };
`;

/** The bundle's QUIC module (transport/quic), one instance for each realm that calls it, as
 *  a slot holds one: `call(bytes)` as `host.call("quic", bytes)` answers. */
const QUIC = new WebAssembly.Module(readFileSync(join(root, "transport", "quic", "quic.wasm")));
function quicModule() {
  let memory = null;
  const { exports: m } = new WebAssembly.Instance(QUIC, hostCryptoImports(nodeCrypto, () => memory));
  memory = m.memory;
  const at = m.scratch.value;
  return (input) => {
    new Uint8Array(m.memory.buffer).set(input, at);
    const n = m.handle(input.length);
    if (n < 0) throw new Error("quic: refused");
    return new Uint8Array(m.memory.buffer).slice(at, at + n);
  };
}

/** The pure helpers, from a realm of their own. */
const LIB = vm.createContext({ setTimeout, clearTimeout, performance, __host: null });
vm.runInContext(UDP_SOURCE, LIB);
const { ipv6Text } = LIB;

/** One node's UDP side over `raw`: the transport's parts in a realm, and the host's
 *  datagram service, which they reach as they reach it in the transport (`link/udp*`).
 *  `open(offer, iceServers)` starts a negotiation, its messages up recorded as
 *  `[tag, text]` and its stream as `data` once a path is found. */
function udpRealm(raw = nodeRawDatagrams()) {
  const driver = new TransportHost({ datagrams: raw, suppressLinkLog: true });
  const net = driver.rawNet();
  const ctx = vm.createContext({ setTimeout, clearTimeout, performance });
  const quic = quicModule();
  ctx.__host = {
    async call(name, payload) {
      // The realm lays a call's parts back to back (realm.c).
      const p = new Uint8Array(Array.isArray(payload) ? Buffer.concat(payload) : payload);
      if (name === "quic") return quic(p);
      if (name === "link/udpBind") {
        const s = await net.udpBind();
        const a = enc.encode(s.addresses);
        const out = new Uint8Array(6 + a.length);
        new DataView(out.buffer).setUint32(0, s.id);
        out[4] = s.port >> 8; out[5] = s.port & 255;
        out.set(a, 6);
        return out;
      }
      if (name === "link/udpSend") { net.udpSend(p); return new Uint8Array(0); }
      if (name === "link/udpClose") { net.udpClose(new DataView(p.buffer).getUint32(0)); return new Uint8Array(0); }
      if (name === "crypto/random") return new Uint8Array(randomBytes(new DataView(p.buffer).getUint32(0)));
      if (name === "crypto/sha256") return new Uint8Array(sha256(p));
      throw new Error(`no host name ${name}`);
    },
  };
  vm.runInContext(UDP_SOURCE, ctx);
  driver.activate((input) => ctx.__handle(joined(input)));
  const accepted = [];
  const open = async (offer, iceServers = [], sid = SID) => {
    const n = await ctx.__open(offer, iceServers, new Uint8Array(sid));
    if (!n) return null;
    const o = { n, up: [], data: null, get closed() { return n.dead; } };
    n.start({
      up: (tag, text) => o.up.push([tag, text]),
      open: (_id, stream) => { o.data = stream; accepted.push(stream); standIn(stream, offer); },
      closed: () => {},
    });
    return o;
  };
  return { accepted, open, close: () => { ctx.__stop(); driver.close(); } };
}

/** The link's handshake (ake.js), which the connection's is, stood in for: three messages,
 *  then each end's handshake secrets and session keys, as the link hands them down. The
 *  dialing end speaks first. */
function standIn(stream, dials) {
  const key = (n) => new Uint8Array(32).fill(n);
  const [hsI, hsR, i2r, r2i] = [key(1), key(2), key(3), key(4)];
  stream.handshakeReader((m) => {
    if (m[0] === 1) {
      stream.handshakeKeys(hsR, hsI);
      stream.handshake(Uint8Array.of(2));
    } else if (m[0] === 2) {
      stream.handshakeKeys(hsI, hsR);
      stream.handshake(Uint8Array.of(3));
      stream.keys(i2r, r2i);
    } else if (m[0] === 3) {
      stream.keys(r2i, i2r);
    }
  });
  // As wide as ake.js's first message, so the client's first flight takes two datagrams.
  if (dials) stream.handshake(new Uint8Array(1233).fill(1));
}

/** Carry each side's messages to the other, as the transport does, until both have a
 *  data link. */
async function negotiate(A, B, iceServers = []) {
  const offer = await A.open(true, iceServers), answer = await B.open(false, iceServers);
  const carried = [0, 0];
  const carry = () => {
    for (; carried[0] < offer.up.length; carried[0]++) answer.n.down(...offer.up[carried[0]]);
    for (; carried[1] < answer.up.length; carried[1]++) offer.n.down(...answer.up[carried[1]]);
  };
  const timer = setInterval(carry, 5);
  await until(() => offer.data && answer.data, 5000, "both data links");
  clearInterval(timer);
  return { offer, answer, a: offer.data, b: answer.data };
}

/** What a stream's reader, the link, is handed. `hold()` keeps it decoding the next read
 *  until `release()`, as a link busy with its records does. */
function reader(stream) {
  const parts = [];
  let go = null;
  const r = {
    length: 0, largest: 0, held: false,
    get closed() { return stream.gone; },
    bytes: () => Buffer.concat(parts),
    hold() { r.held = true; },
    release() { r.held = false; const g = go; go = null; g?.(); },
  };
  stream.reader((b) => {
    parts.push(Buffer.from(b));
    r.length += b.length;
    r.largest = Math.max(r.largest, b.length);
    return r.held ? new Promise((resolve) => { go = resolve; }) : Promise.resolve();
  });
  return r;
}

/** Write `bytes` in pieces of random size, as the link's records come. */
function writeInPieces(stream, bytes) {
  for (let at = 0; at < bytes.length;) {
    const n = Math.min(bytes.length - at, 1 + Math.floor(Math.random() * 40_000));
    stream.send(bytes.subarray(at, at + n));
    at += n;
  }
}

/** Write `bytes` as `writeInPieces` does, holding off while 8 MiB wait for the
 *  connection, as the link's own outbound bounds do. */
async function writePaced(stream, bytes) {
  for (let at = 0; at < bytes.length; at += CREDIT) {
    while (stream.unsent.bytes > 8 * CREDIT) await settle(5);
    writeInPieces(stream, bytes.subarray(at, at + CREDIT));
  }
}

/** A batch of one datagram, as a platform hands one over: `[n u8][ip n][port u16][len u16][bytes]`. */
function batchOf(host, port, bytes) {
  const ip = host.includes(":") ? ipv6Bytes(host) : Uint8Array.from(host.split("."), Number);
  const out = new Uint8Array(5 + ip.length + bytes.length);
  out[0] = ip.length;
  out.set(ip, 1);
  const at = 1 + ip.length;
  out[at] = port >> 8; out[at + 1] = port & 255;
  out[at + 2] = bytes.length >> 8; out[at + 3] = bytes.length & 255;
  out.set(bytes, at + 4);
  return out;
}

/** One datagram as a send batch carries it, alone in its socket's group:
 *  `[socket u32][len u32][n u8][ip n][port u16][len u16][bytes]`. */
function sendOf(id, host, port, bytes) {
  const ip = host.includes(":") ? ipv6Bytes(host) : Uint8Array.from(host.split("."), Number);
  const out = new Uint8Array(13 + ip.length + bytes.length);
  out[0] = id >>> 24; out[1] = (id >>> 16) & 255; out[2] = (id >>> 8) & 255; out[3] = id & 255;
  const len = out.length - 8;
  out[6] = len >> 8; out[7] = len & 255;
  out[8] = ip.length;
  out.set(ip, 9);
  const at = 9 + ip.length;
  out[at] = port >> 8; out[at + 1] = port & 255;
  out[at + 2] = bytes.length >> 8; out[at + 3] = bytes.length & 255;
  out.set(bytes, at + 4);
  return out;
}

/** Raw datagrams over a platform of `{ addresses() -> string[], bind() -> { port, socket } }`,
 *  each socket `{ send(bytes, port, host), onMessage(cb), close() }`: the shape this file's
 *  fake networks are written in. */
function rawOver(platform) {
  const sockets = new Map();
  let seq = 0;
  return {
    async bind(deliver) {
      const { port, socket } = await platform.bind();
      const id = ++seq;
      sockets.set(id, socket);
      socket.onMessage((bytes, host, from) => deliver(batchOf(host, from, bytes)));
      return { id, port };
    },
    // An IPv6 host as RFC 5952 writes it, as these networks name their machines.
    send: (batch) => forEachDatagram(batch, (id, host, port, bytes) =>
      sockets.get(id)?.send(bytes, port, host.includes(":") ? ipv6Text(ipv6Bytes(host)) : host)),
    close: (id) => { sockets.get(id)?.close(); sockets.delete(id); },
    addresses: () => platform.addresses().join("\n"),
  };
}

/** Node's sockets in that shape, with `addresses` as given. */
function nodePlatform(addresses) {
  const raw = nodeRawDatagrams();
  return {
    addresses,
    async bind() {
      let handler = () => {};
      const { id, port } = await raw.bind((batch) => {
        const b = new Uint8Array(batch);
        for (let at = 0; at < b.length;) {
          const n = b[at], ip = b.subarray(at + 1, at + 1 + n);
          const from = (b[at + 1 + n] << 8) | b[at + 2 + n], len = (b[at + 3 + n] << 8) | b[at + 4 + n];
          handler(b.slice(at + 5 + n, at + 5 + n + len), n === 4 ? ip.join(".") : ipv6Text(ip), from);
          at += 5 + n + len;
        }
      }, 1 << 20);
      return { port, socket: { send: (bytes, p, h) => raw.send(sendOf(id, h, p, bytes)), onMessage: (cb) => { handler = cb; }, close: () => raw.close(id) } };
    },
  };
}

// ── the connection, over an in-memory fabric ─────────────────────────────────

/** Whether a datagram is one of QUIC's short-header packets, which carry the stream. */
const isShort = (p) => (p[0] & 0xc0) === 0x40;

/** Machines joined by a fabric that drops `loss` of what crosses, sends `dup` of it twice,
 *  and holds `late` of it back 5 ms, behind what was sent after it, or takes `delay` ms
 *  each way. `cut()` drops everything from then on, and a datagram larger than `mtu` is
 *  dropped; both it and `loss` can change. A machine made `toA` is b, and the next
 *  `dropToA` datagrams it sends are dropped, as are the long-header packets either end sends
 *  whose index among them is in `dropLong`. While `held` is an array, what b sends waits
 *  in it, as the acks of a peer whose loop is held do, and `release()` hands it all over at
 *  once. `largest` is the largest short-header packet a sent b that the path carries, since
 *  it was last set to 0: a probe past the path's MTU is sent, and lost.
 *  An attacker on the wire sees every datagram in `sniffed`, `{to, bytes}`, and can
 *  `inject(from, to, bytes)` any it likes, from any address. */
function fabric({ loss = 0, dup = 0, late = 0, mtu = Infinity, delay = 0, dropLong = [] } = {}) {
  const sockets = new Map();
  const bound = new Map();
  let nextPort = 40000;
  const f = {
    loss, mtu, dead: false, largest: 0, dropToA: 0, long: 0, held: null, sniffed: [],
    cut: () => { f.dead = true; },
    release: () => { const held = f.held ?? []; f.held = null; for (const go of held) go(); },
    addrOf: (name) => bound.get(name),
    inject: (from, to, bytes) => setImmediate(() => {
      const s = sockets.get(`${to.host}:${to.port}`);
      if (s && !s.closed) s.handler?.(Uint8Array.from(bytes), from.host, from.port);
    }),
    machine: (ip, toA) => ({
      addresses: () => [ip],
      async bind() {
        const port = nextPort++;
        if (!bound.has(toA ? "b" : "a")) bound.set(toA ? "b" : "a", { host: ip, port });
        const socket = {
          handler: null, closed: false,
          send(bytes, toPort, toHost) {
            if (socket.closed) return;
            const p = Uint8Array.from(bytes);
            f.sniffed.push({ to: { host: toHost, port: toPort }, bytes: p });
            if (!toA && isShort(p) && p.length <= f.mtu) f.largest = Math.max(f.largest, p.length);
            if (toA && f.dropToA > 0) { f.dropToA--; return; }
            if ((p[0] & 0xc0) === 0xc0 && dropLong.includes(f.long++)) return;
            const copies = f.dead || p.length > f.mtu || Math.random() < f.loss ? 0 : Math.random() < dup ? 2 : 1;
            for (let i = 0; i < copies; i++) {
              const arrive = () => {
                const to = sockets.get(`${toHost}:${toPort}`);
                if (to && !to.closed) to.handler?.(Uint8Array.from(p), ip, port);
              };
              if (toA && f.held) f.held.push(arrive);
              else if (delay > 0) setTimeout(arrive, delay);
              else if (Math.random() < late) setTimeout(arrive, 5);
              else setImmediate(arrive);
            }
          },
          onMessage(cb) { socket.handler = cb; },
          close() { socket.closed = true; },
        };
        sockets.set(`${ip}:${port}`, socket);
        return { port, socket };
      },
    }),
  };
  return f;
}

/** a at 10.0.0.1 and b at 10.0.0.2 on a fabric, with a path negotiated between them and
 *  its handshake done: a close before it is a hard one. */
async function streamPair(opts) {
  const pair = fabric(opts);
  const A = udpRealm(rawOver(pair.machine("10.0.0.1", false))), B = udpRealm(rawOver(pair.machine("10.0.0.2", true)));
  const { a, b } = await negotiate(A, B);
  await until(() => a.authed && b.authed, 5000, "both handshakes");
  pair.close = () => { A.close(); B.close(); };
  return Object.assign(pair, { a, b, A, B });
}

console.log("\nUDP: the connection (§12.7)\n");

await test("a server whose first Initial is the second piece of the client's first message starts again from the next", async () => {
  // The first piece lost, ngtcp2 tells the server to send a Retry; the path is validated
  // already, so it waits for the client's retransmission instead of ending.
  const pair = await streamPair({ dropLong: [0] });
  assert(pair.a.authed && pair.b.authed, "both handshakes complete");
  pair.close();
});

await test("the connection delivers in order through loss, repeats and reordering, both ways", async () => {
  const pair = await streamPair({ loss: 0.05, dup: 0.02, late: 0.02 });
  const toB = randomBytes(1024 * 1024), toA = randomBytes(128 * 1024);
  const atB = reader(pair.b), atA = reader(pair.a);
  writeInPieces(pair.a, toB);
  writeInPieces(pair.b, toA);
  await until(() => atB.length === toB.length && atA.length === toA.length, 30_000, "both directions to arrive");
  assert(atB.bytes().equals(toB) && atA.bytes().equals(toA), "what arrives is what was written, in order");
  pair.close();
});

await test("a reader still decoding stops the sender at its window, and lets it go again", async () => {
  const pair = await streamPair();
  const atB = reader(pair.b);
  atB.hold();
  const data = randomBytes(12 * CREDIT);
  writeInPieces(pair.a, data);
  await settle(300);
  assert(atB.length <= MAX_READ, `the reader has its first read only, ${atB.length}`);
  assert(pair.a.unsent.bytes > 0, "the sender keeps what is past the window");
  atB.release();
  await until(() => atB.length === data.length, 10_000, "the rest once the reader reads");
  assert(atB.bytes().equals(data), "and in order");
  assert(atB.largest === MAX_READ, `what was held is handed over in large reads, the largest ${atB.largest}`);
  pair.close();
});

await test("a sender held at its window goes on at once, though the ack that lets it go is lost", async () => {
  const pair = await streamPair();
  const atB = reader(pair.b);
  atB.hold();
  const data = randomBytes(6 * CREDIT);
  writeInPieces(pair.a, data);
  await settle(300);
  pair.dropToA = 1;
  const t0 = performance.now();
  atB.release();
  await until(() => atB.length === data.length, 5000, "the rest, without waiting for a keepalive");
  const ms = performance.now() - t0;
  assert(ms < 1000 && atB.bytes().equals(data), `it arrives in order in ${ms.toFixed(0)} ms`);
  pair.close();
});

await test("a reader slow to decode each read takes a long stream that never drains", async () => {
  const pair = await streamPair();
  const parts = [];
  let length = 0;
  pair.b.reader((bytes) => {
    parts.push(Buffer.from(bytes)); length += bytes.length;
    return new Promise((r) => setTimeout(r, 2));
  });
  const data = randomBytes(24 * CREDIT);
  void writePaced(pair.a, data);
  await until(() => length === data.length || pair.b.gone, 30_000, "all of it");
  assert(!pair.b.gone && Buffer.concat(parts).equals(data), `in order and open, ${length} of ${data.length}`);
  pair.close();
});

await test("packets grow to 1452 bytes on a path that carries them, and stay 1200 on one that does not", async () => {
  for (const [mtu, want] of [[Infinity, 1452], [1451, 1200]]) {
    const pair = await streamPair({ mtu });
    const atB = reader(pair.b);
    await settle(100);
    const data = randomBytes(4 * CREDIT);
    writeInPieces(pair.a, data);
    await until(() => atB.length === data.length, 10_000, "the data to arrive");
    assert(atB.bytes().equals(data), "intact");
    assert(pair.largest === want, `on a path carrying ${mtu}, the largest packet is ${want}: ${pair.largest}`);
    pair.close();
  }
});

await test("paths whose peers stop acking share one limit on what waits, past which the one holding the most closes", async () => {
  // Each path may hold 16 MiB, in the one heap of the realm that runs them all.
  const net = fabric(), MiB = 1 << 20;
  const A = udpRealm(rawOver(net.machine("10.0.0.1", false)));
  const others = [2, 3, 4].map((n) => udpRealm(rawOver(net.machine(`10.0.0.${n}`, true))));
  try {
    const paths = [];
    for (const B of others) paths.push((await negotiate(A, B)).a);
    await until(() => paths.every((p) => p.authed), 5000, "every handshake");
    net.cut();
    const [most, less, next] = paths;
    for (let i = 0; i < 14; i++) most.send(new Uint8Array(MiB));
    for (let i = 0; i < 12; i++) less.send(new Uint8Array(MiB));
    for (let i = 0; i < 10; i++) next.send(new Uint8Array(MiB));
    assert(most.closing && most.unsent.bytes === 0, "the one holding the most closes, and lets go of what it held");
    assert(!less.closing && !next.closing, "and no other");
    await until(() => most.gone, 5000, "its connection to be dropped");
    for (let i = 0; i < 6; i++) next.send(new Uint8Array(MiB));
    assert(!less.closing && !next.closing, "what it held no longer counts");
  } finally {
    A.close();
    for (const B of others) B.close();
  }
});

await test("a graceful close lets what was written arrive first, then the peer hears the close", async () => {
  const pair = await streamPair({ loss: 0.05, late: 0.02 });
  const atB = reader(pair.b);
  const data = randomBytes(256 * 1024);
  writeInPieces(pair.a, data);
  pair.a.close(true);
  let refused = false;
  try { pair.a.send(Uint8Array.of(1)); } catch { refused = true; }
  assert(refused, "nothing is written after a close");
  await until(() => atB.closed, 10_000, "the close to reach the peer");
  assert(atB.length === data.length && atB.bytes().equals(data), "everything written came before it");
  pair.close();
});

await test("a graceful close hands the peer's reader what it had not read yet, though it was acked", async () => {
  const pair = await streamPair();
  const atB = reader(pair.b);
  atB.hold();
  const data = randomBytes(1024 * 1024);
  writeInPieces(pair.a, data);
  pair.a.close(true);
  await until(() => pair.a.gone, 10_000, "the closing end to see it all acked and close");
  await settle(100);
  assert(!atB.closed && atB.length <= MAX_READ, `the peer keeps what it holds, ${atB.length} read`);
  atB.release();
  await until(() => atB.closed, 10_000, "the close once the reader has the rest");
  assert(atB.length === data.length && atB.bytes().equals(data), `all of it came before the close: ${atB.length}`);
  pair.close();
});

await test("a hard close reaches the peer at once", async () => {
  const pair = await streamPair();
  const atB = reader(pair.b);
  pair.a.send(randomBytes(64 * 1024));
  pair.a.close(false);
  await until(() => atB.closed, 1000, "the peer to hear it");
  pair.close();
});

await test("someone who sees every packet can forge nothing: not a close, an ack, data, or a move", async () => {
  const pair = await streamPair();
  const atB = reader(pair.b), atA = reader(pair.a);
  const first = randomBytes(256 * 1024);
  writeInPieces(pair.a, first);
  await until(() => atB.length === first.length, 5000, "the first bytes");
  const seen = pair.sniffed.splice(0);
  assert(seen.length > 100, `the attacker saw the path's packets, ${seen.length} of them`);
  // From the path's own addresses and from one of the attacker's: every packet again, each
  // with a byte flipped, short headers of junk, and old-style close and ack packets.
  for (const from of [pair.addrOf("a"), { host: "10.0.0.9", port: 4444 }]) {
    for (const s of seen) {
      pair.inject(from, s.to, s.bytes);
      const flipped = Uint8Array.from(s.bytes);
      flipped[flipped.length - 1 - (s.bytes.length % 17)] ^= 1;
      pair.inject(from, s.to, flipped);
    }
    for (let i = 0; i < 50; i++) {
      const junk = randomBytes(1200);
      junk[0] = 0x40 | (junk[0] & 0x3f);
      seen[0].bytes.subarray(1, 9).forEach((x, k) => { junk[1 + k] = x; });
      pair.inject(from, seen[0].to, junk);
    }
  }
  await settle(200);
  const there = randomBytes(512 * 1024), back = randomBytes(128 * 1024);
  writeInPieces(pair.a, there);
  writeInPieces(pair.b, back);
  await until(() => atB.length === first.length + there.length && atA.length === back.length, 10_000, "both ways after the forgeries");
  assert(atB.bytes().equals(Buffer.concat([first, there])) && atA.bytes().equals(back), "intact");
  assert(!atA.closed && !atB.closed, "neither end closed");
  assert(!pair.sniffed.some((s) => s.to.host === "10.0.0.9"), "and nothing was sent to the attacker's address");
  pair.close();
});
// ── the module's ABI, by hand (transport/quic/quic.c) ────────────────────────

/** An address as the module takes one, `[n u8][ip n][port u16]`. */
const addrBytes = (host, port) => batchOf(host, port, new Uint8Array(0)).subarray(0, -2);

/** `OP_OPEN` path `id` on socket 1 with the peer at `peer`, dialed there if `dial`. */
function quicOpen(call, id, dial, peer) {
  const head = new Uint8Array(50);
  const v = new DataView(head.buffer);
  head[0] = 1;
  v.setUint32(1, id);
  head[5] = dial ? 1 : 0;
  v.setFloat64(6, performance.now());
  head.set(randomBytes(32), 14);
  v.setUint32(46, 1);
  return call(Buffer.concat([head, peer]))[0] === 1;
}

/** One `OP_TURN` with `flags` and the `secrets` they name, the link's `msgs`, a `write`,
 *  one `batch` and up to `read` bytes read: its events, what was accepted, how much was
 *  read, the link's messages up and the datagrams to send. */
function quicTurn(call, id, { flags = 0, secrets = [], msgs = [], write = new Uint8Array(0), batch = null, read = 0 } = {}) {
  const parts = [];
  const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  const head = Buffer.alloc(18);
  head[0] = 2;
  head.writeUInt32BE(id, 1);
  head.writeDoubleBE(performance.now(), 5);
  head[13] = flags;
  head.writeUInt32BE(read, 14);
  parts.push(head, ...secrets, Uint8Array.of(msgs.length));
  for (const m of msgs) parts.push(u32(m.length), m);
  parts.push(u32(write.length), write);
  if (batch) parts.push(u32(batch.length), batch);
  const r = Buffer.from(call(Buffer.concat(parts)));
  const readLen = r.readUInt32BE(13), hsLen = r.readUInt32BE(17), up = [];
  for (let o = 22 + readLen; o < 22 + readLen + hsLen; o += 4 + r.readUInt32BE(o)) {
    up.push(r.subarray(o + 4, o + 4 + r.readUInt32BE(o)));
  }
  return { events: r[0], accepted: r.readUInt32BE(1), read: readLen, up, sends: r.subarray(22 + readLen + hsLen + 4 * r[21]) };
}

/** Datagrams to send, `([socket u32][len u32]([host][port u16][len u16][bytes])*)*`, as the
 *  peer reads them, a batch from `from`. */
function asBatch(sends, from) {
  const out = [];
  for (let at = 0; at < sends.length;) {
    const end = at + 8 + sends.readUInt32BE(at + 4);
    for (let d = at + 8; d < end;) {
      const p = d + 1 + sends[d], len = sends.readUInt16BE(p + 2);
      out.push(from, sends.subarray(p + 2, p + 4 + len));
      d = p + 4 + len;
    }
    at = end;
  }
  return Buffer.concat(out);
}

await test("the answering end takes its connection from its peer's address alone, though a stranger's Initial comes first", async () => {
  const call = quicModule();
  const server = addrBytes("10.0.0.2", 4000), peer = addrBytes("10.0.0.1", 5000), stranger = addrBytes("10.0.0.9", 6000);
  assert(quicOpen(call, 1, false, peer) && quicOpen(call, 2, true, server) && quicOpen(call, 3, true, server), "opened");
  const theirs = quicTurn(call, 2, { msgs: [Uint8Array.of(9)] }).sends;
  const ours = quicTurn(call, 3, { msgs: [Uint8Array.of(1)] }).sends;
  const { up } = quicTurn(call, 1, { batch: Buffer.concat([asBatch(theirs, stranger), asBatch(ours, peer)]) });
  assert(up.length === 1 && up[0][0] === 1, `the link hears its peer's first message only: ${up.map((m) => m[0])}`);
});

await test("a path holds what it has written, not a whole window, so many fit in the module at once", async () => {
  const call = quicModule();
  const server = addrBytes("10.0.0.2", 4000), write = randomBytes(1024);
  // The module's memory is capped at 48 MiB: 32 paths holding a 4 MiB window each would not fit.
  for (let id = 1; id <= 32; id++) {
    assert(quicOpen(call, id, true, server), `path ${id} opened`);
    const { accepted } = quicTurn(call, id, { msgs: [Uint8Array.of(1)], write });
    assert(accepted === write.length, `path ${id} takes its write: ${accepted}`);
  }
});

/** Path `id` up between its answering end on `server`, at 10.0.0.2:4000, and its dialing end
 *  on `client`, at `from`, the link's handshake stood in for as `standIn` does. Answers the
 *  connection ID the answering end named in its first packet. */
function quicLink(server, client, id, from) {
  const at = addrBytes("10.0.0.2", 4000), key = (n) => new Uint8Array(32).fill(n);
  assert(quicOpen(server, id, false, from) && quicOpen(client, id, true, at), `path ${id} opened`);
  // What an end's link hands down on hearing each of the three messages.
  const answer = {
    1: { flags: 4, secrets: [key(2), key(1)], msgs: [Uint8Array.of(2)] },
    2: { flags: 12, secrets: [key(1), key(2), key(3), key(4)], msgs: [Uint8Array.of(3)] },
    3: { flags: 8, secrets: [key(4), key(3)] },
  };
  const dialer = { call: client, me: from, next: { msgs: [new Uint8Array(1233).fill(1)] }, inbox: [] };
  const answerer = { call: server, me: at, next: {}, inbox: [] };
  let cid = null;
  for (let i = 0; i < 10; i++) {
    for (const [end, peer] of [[dialer, answerer], [answerer, dialer]]) {
      const r = quicTurn(end.call, id, { ...end.next, batch: end.inbox.length > 0 ? Buffer.concat(end.inbox.splice(0)) : null });
      end.next = r.up.length > 0 ? answer[r.up.at(-1)[0]] : {};
      if (r.sends.length === 0) continue;
      peer.inbox.push(asBatch(r.sends, end.me));
      // The first datagram's long header: its source connection ID.
      const d = r.sends.subarray(13 + r.sends[8]);
      if (end === answerer && !cid) cid = d.subarray(7 + d[5], 7 + d[5] + d[6 + d[5]]);
    }
  }
  return cid;
}

/** A 1-RTT packet to `cid`, numbered `pn`, carrying `len` bytes of the dialing end's stream at
 *  `off`, sealed as `quicLink`'s dialing end seals: under its session secret, key(3). */
function sealedStream(cid, pn, off, len) {
  const kdf = (label) => nodeCrypto.createHmac("sha256", new Uint8Array(32).fill(3)).update(label).digest();
  const head = Buffer.concat([Uint8Array.of(0x43), cid, Buffer.alloc(4)]), at = head.length - 4;
  head.writeUInt32BE(pn, at);
  // A STREAM frame with offset and length, on the dialing end's stream, 2.
  const frame = Buffer.alloc(8 + len);
  frame[0] = 0x0e;
  frame[1] = 2;
  frame.writeUInt32BE((0x80000000 | off) >>> 0, 2);
  frame.writeUInt16BE(0x4000 | len, 6);
  const nonce = kdf("seedkernel-quic-iv-v1").subarray(0, 12);
  for (let i = 0; i < 4; i++) {
    nonce[8 + i] ^= head[at + i];
  }
  const gcm = nodeCrypto.createCipheriv("aes-256-gcm", kdf("seedkernel-quic-key-v1"), nonce).setAAD(head);
  const p = Buffer.concat([head, gcm.update(frame), gcm.final(), gcm.getAuthTag()]);
  const mask = nodeCrypto.createCipheriv("aes-256-ecb", kdf("seedkernel-quic-hp-v1"), null).setAutoPadding(false).update(p.subarray(at + 4, at + 20));
  p[0] ^= mask[0] & 0x1f;
  for (let i = 0; i < 4; i++) {
    p[at + i] ^= mask[1 + i];
  }
  return Buffer.concat([Uint8Array.of(p.length >> 8, p.length & 255), p]);
}

await test("peers that make their connections hold the module's heap lose them, and never one that holds less", async () => {
  const call = quicModule(), peers = quicModule(), WINDOW = 4 << 20, MiB = 1 << 20;
  const at = addrBytes("10.0.0.2", 4000), honest = addrBytes("10.0.1.1", 5000);
  quicLink(call, peers, 1, honest);
  // Each of the others leaves a gap at the start of its stream and sends the rest of its
  // window, all of which the module holds until the gap is filled: twelve windows are more
  // than its 48 MiB.
  for (let id = 2; id <= 13; id++) {
    const from = addrBytes(`10.0.1.${id}`, 5000), cid = quicLink(call, peers, id, from);
    let pn = 1000;
    for (let off = 1200; off < WINDOW;) {
      const batch = [];
      for (let i = 0; i < 64 && off < WINDOW; i++, off += 1200) {
        batch.push(from, sealedStream(cid, pn++, off, Math.min(1200, WINDOW - off)));
      }
      quicTurn(call, id, { batch: Buffer.concat(batch) });
    }
  }
  let closed = 0;
  for (let id = 2; id <= 13; id++) {
    if (quicTurn(call, id).events & 2) closed++;
  }
  assert(closed > 0, "some of them lost their connections");
  // The honest connection, which holds less than any of them, moves a MiB each way.
  const piece = randomBytes(128 * 1024);
  const wrote = [0, 0];
  let toServer = null, there = 0, back = 0;
  for (let i = 0; i < 500 && (there < MiB || back < MiB); i++) {
    const s = quicTurn(call, 1, { write: wrote[0] < MiB ? piece : undefined, batch: toServer, read: 1 << 18 });
    assert(!(s.events & 2), "the honest connection is open");
    wrote[0] += s.accepted;
    back += s.read;
    const c = quicTurn(peers, 1, { write: wrote[1] < MiB ? piece : undefined, batch: s.sends.length > 0 ? asBatch(s.sends, at) : null, read: 1 << 18 });
    wrote[1] += c.accepted;
    there += c.read;
    toServer = c.sends.length > 0 ? asBatch(c.sends, honest) : null;
  }
  assert(there >= MiB && back >= MiB, `it moved ${there} bytes there and ${back} back`);
  // And a new peer still connects.
  assert(quicLink(call, peers, 14, addrBytes("10.0.1.14", 5000)), "a new path comes up");
});

// ── STUN ─────────────────────────────────────────────────────────────────────

/** A Binding success for `req` naming `host`:`port`, as seedrelay's `--stun` writes one. */
function stunAnswer(req, host, port) {
  const out = Buffer.alloc(32);
  out.writeUInt16BE(0x0101, 0);
  out.writeUInt16BE(12, 2);
  Buffer.from(req).copy(out, 4, 4, 20);
  out.writeUInt16BE(0x0020, 20);
  out.writeUInt16BE(8, 22);
  out[25] = 1;
  out.writeUInt16BE(port ^ 0x2112, 26);
  host.split(".").forEach((o, i) => { out[28 + i] = Number(o) ^ out[4 + i]; });
  return out;
}

// ── the punch, over real UDP ─────────────────────────────────────────────────

console.log("\nUDP: finding a path (§12.7)\n");

await test("two ends punch a path, and its stream carries bytes both ways", async () => {
  const A = udpRealm(), B = udpRealm();
  const { offer, answer, a, b } = await negotiate(A, B);
  assert(offer.up[0][0] === RTC_TAG.OFFER && offer.up[0][1] === "", "the offer is empty");
  assert(answer.up[0][0] === RTC_TAG.ANSWER, "the answer comes first on the answering side");
  assert(offer.up.slice(1).every(([tag, text]) => tag === RTC_TAG.CANDIDATE && /:\d+$/.test(text)),
    "then the candidates, each a host:port");
  const atA = reader(a), atB = reader(b);
  const there = randomBytes(300_000), back = randomBytes(5000);
  a.send(there);
  b.send(back);
  await until(() => atB.length === there.length && atA.length === back.length, 5000, "the bytes");
  assert(atB.bytes().equals(there) && atA.bytes().equals(back), "intact");
  offer.n.close();
  await until(() => atB.closed, 2000, "ending one end's negotiation to close the other's stream");
  A.close(); B.close();
});

// A relay answers STUN on the ports nodes ask it at, so the occupant may name the port.
await test("a socket bound on a named port is there, and a port in use is socket 0", async () => {
  const probe = createSocket("udp4");
  await new Promise((r) => probe.bind(0, r));
  const port = probe.address().port;
  probe.close();
  const driver = new TransportHost({ datagrams: nodeRawDatagrams(), suppressLinkLog: true });
  driver.activate(() => Promise.resolve(new Uint8Array()));
  const net = driver.rawNet();
  try {
    const s = await net.udpBind(port);
    assert(s.id !== 0 && s.port === port, `bound on ${port}, got ${s.port}`);
    assert((await net.udpBind(port)).id === 0, "the same port again is no socket");
    assert((await net.udpBind(0)).port !== port, "port 0 is one the OS picks");
  } finally {
    driver.close();
  }
});

await test("an end with no socket from its host has no path, which the transport takes as no route", async () => {
  const A = udpRealm({ ...nodeRawDatagrams(), bind: async () => { throw new Error("no sockets"); } });
  assert(await A.open(true) === null, "the negotiation is refused before it starts");
  A.close();
});

/** Node's sockets, with `rebind()` moving the socket to a new port, as a NAT that drops its
 *  mapping does: the peer sees this end arrive from another address. */
function rebindable() {
  const node = nodePlatform(() => ["127.0.0.1"]);
  let cur, handler;
  return {
    addresses: () => ["127.0.0.1"],
    async bind() {
      cur = await node.bind();
      const socket = {
        send: (b, port, host) => cur.socket.send(b, port, host),
        onMessage: (cb) => { handler = cb; cur.socket.onMessage(cb); },
        close: () => cur.socket.close(),
      };
      return { port: cur.port, socket };
    },
    async rebind() {
      const old = cur;
      cur = await node.bind();
      cur.socket.onMessage(handler);
      old.socket.close();
    },
  };
}

await test("a peer that moves to another address keeps its stream, once the new address answers", async () => {
  const moving = rebindable();
  const A = udpRealm(rawOver(moving)), B = udpRealm();
  const { a, b } = await negotiate(A, B);
  const atA = reader(a), atB = reader(b);
  const before = randomBytes(200_000);
  a.send(before);
  await until(() => atB.length === before.length, 5000, "the bytes before the move");
  await moving.rebind();
  // Well inside the 30 s a silent path is given: only a path that moved gets these across.
  const there = randomBytes(300_000), back = randomBytes(300_000);
  a.send(there);
  b.send(back);
  await until(() => atB.length === before.length + there.length && atA.length === back.length, 3000,
    "both directions after the move");
  assert(atB.bytes().equals(Buffer.concat([before, there])) && atA.bytes().equals(back), "intact, and in order");
  assert(!atA.closed && !atB.closed, "neither stream closed");
  A.close(); B.close();
});

/** Two machines on two networks, 10.1/16 and 10.2/16, with an address on each, listed in
 *  opposite orders. A datagram leaves from the sender's address on the network it goes to,
 *  as a route picks it, so each end sees the other arrive from the address it sent to. It
 *  takes 20 ms, so each end's own probes are answered before the other's reach it, and the
 *  two take paths on different networks. `moves` counts how often an end's stream packets
 *  change destination: each is its path moving. */
function twoNetworks() {
  const sockets = new Map();
  const moves = { n: 0 };
  let nextPort = 40000;
  const machine = (n, nets) => ({
    addresses: () => nets.map((net) => `10.${net}.0.${n}`),
    async bind() {
      const port = nextPort++;
      let dataTo = null;
      const socket = {
        handler: null, closed: false,
        send(bytes, toPort, toHost) {
          const from = `10.${toHost.split(".")[1]}.0.${n}`, copy = Uint8Array.from(bytes);
          if (isShort(copy)) {
            const to = `${toHost}:${toPort}`;
            if (dataTo !== null && dataTo !== to) moves.n++;
            dataTo = to;
          }
          setTimeout(() => {
            const to = sockets.get(`${toHost}:${toPort}`);
            if (!socket.closed && to && !to.closed) to.handler?.(copy, from, port);
          }, 20);
        },
        onMessage(cb) { socket.handler = cb; },
        close() { socket.closed = true; },
      };
      for (const net of nets) sockets.set(`10.${net}.0.${n}:${port}`, socket);
      return { port, socket };
    },
  });
  return [machine(1, [1, 2]), machine(2, [2, 1]), moves];
}

await test("two ends with two addresses each settle on one path, though each first takes the other's", async () => {
  const [one, two, moves] = twoNetworks();
  const A = udpRealm(rawOver(one)), B = udpRealm(rawOver(two));
  const { a, b } = await negotiate(A, B);
  const atA = reader(a), atB = reader(b);
  const there = randomBytes(500_000), back = randomBytes(500_000);
  a.send(there);
  b.send(back);
  await until(() => atB.length === there.length && atA.length === back.length, 10_000, "the bytes");
  assert(atB.bytes().equals(there) && atA.bytes().equals(back), "intact");
  // One end follows the other's address, once; both following at once swaps them forever.
  assert(moves.n <= 2, `the paths settle, after ${moves.n} moves`);
  A.close(); B.close();
});

/** A platform whose socket records where it sends, as `host port`. */
function recording(sentTo) {
  return {
    addresses: () => ["127.0.0.1"],
    async bind() {
      return { port: 1, socket: { send: (_b, port, host) => sentTo.add(`${host} ${port}`), onMessage() {}, close() {} } };
    },
  };
}

await test("a peer's candidates are probed up to a cap, so it cannot aim this node's probes at a crowd", async () => {
  const sentTo = new Set();
  const A = udpRealm(rawOver(recording(sentTo)));
  const answer = await A.open(false);
  answer.n.down(RTC_TAG.OFFER, "");
  for (let i = 1; i <= 40; i++) answer.n.down(RTC_TAG.CANDIDATE, `192.0.2.${i}:9`);
  await settle(120);
  assert(sentTo.size === 16, `probes go to 16 addresses, went to ${sentTo.size}`);
  A.close();
});

/** A platform with one socket, at 127.0.0.1 port 1, that keeps what it sends as
 *  `{ b, port, host }` in `sent`, and `deliver(bytes, host, port)`, as if it read them. */
function capturing() {
  const io = { sent: [], deliver: null };
  io.platform = {
    addresses: () => ["127.0.0.1"],
    async bind() {
      return { port: 1, socket: { send: (b, port, host) => io.sent.push({ b: Buffer.from(b), port, host }), onMessage: (cb) => { io.deliver = cb; }, close() {} } };
    },
  };
  return io;
}

await test("only the peer's value draws an answer, and only its ack of the challenge sent there is the offering end's path", async () => {
  const io = capturing();
  const A = udpRealm(rawOver(io.platform));
  const offer = await A.open(true);
  offer.n.down(RTC_TAG.ANSWER, "");
  const mine = VALUES.subarray(0, 8), theirs = VALUES.subarray(8, 16), peer = "192.0.2.1";
  const datagram = (type, value, challenge) => Buffer.concat([Buffer.of(type), value, challenge]);
  const asked = randomBytes(8);
  // Its own probe, sent back to it, and a stranger's probe and ack.
  io.deliver(datagram(0x30, mine, asked), peer, 9);
  io.deliver(datagram(0x30, Buffer.alloc(8), asked), peer, 9);
  io.deliver(datagram(0x31, Buffer.alloc(8), asked), peer, 9);
  await settle(100);
  assert(io.sent.length === 0 && offer.data === null, "none of them is answered or taken");
  io.deliver(datagram(0x30, theirs, asked), peer, 9);
  await until(() => io.sent.length >= 2, 2000, "an answer");
  const challenge = io.sent[1].b.subarray(9);
  assert(io.sent[0].b.equals(datagram(0x31, mine, asked)) && io.sent[1].b.equals(datagram(0x30, mine, challenge)) && challenge.length === 8,
    "the peer's probe is acked with its own challenge, then probed back under one of this end's");
  // The peer's ack, replayed from another address, and an ack there of another challenge.
  io.deliver(datagram(0x31, theirs, challenge), "192.0.2.2", 9);
  io.deliver(datagram(0x31, theirs, asked), peer, 9);
  await settle(100);
  assert(offer.data === null, "neither is a path");
  io.deliver(datagram(0x31, theirs, challenge), peer, 9);
  await until(() => offer.data !== null, 2000, "the path, on the peer's ack");
  A.close();
});

await test("the address a STUN server sees is a candidate, and a path can be found through it alone", async () => {
  // A server on this machine, which sees each end at 127.0.0.1, and ends that know no
  // address of their own: the only candidates are what STUN tells them.
  const server = createSocket("udp4");
  let asked = 0;
  server.on("message", (m, from) => { asked++; server.send(stunAnswer(m, from.address, from.port), from.port, from.address); });
  await new Promise((r) => server.bind(0, "127.0.0.1", r));
  const A = udpRealm(rawOver(nodePlatform(() => []))), B = udpRealm(rawOver(nodePlatform(() => [])));
  const { offer, answer } = await negotiate(A, B, [{ urls: `stun:127.0.0.1:${server.address().port}` }]);
  assert(asked >= 2, "each end asked the server");
  const candidates = [...offer.up, ...answer.up].filter(([tag]) => tag === RTC_TAG.CANDIDATE).map(([, t]) => t);
  assert(candidates.length === 2 && candidates.every((c) => c.startsWith("127.0.0.1:")),
    `one candidate each, the address the server saw, got ${candidates}`);
  A.close(); B.close();
  server.close();
});

/** An in-memory internet of NATs, in RFC 4787's terms, with a STUN server answering on two
 *  ports at 198.51.100.1, as seedrelay's `--stun` does. A `moderate` NAT keeps one public
 *  port per socket (endpoint-independent mapping); a `strict` one gives each destination a
 *  random public port of the 64,512 above 1023 (endpoint-dependent), as Linux's
 *  `masquerade random` does. Both let in only an address and port a socket has sent to.
 *  Each NAT is a platform, whose machine's own address the world cannot reach, and which
 *  counts the sockets bound and the datagrams sent. With `v6`, the machine also has an IPv6
 *  address, `ip6`, routed end to end with no NAT, behind a firewall that lets in only an
 *  address and port a socket has sent to, as a home router's IPv6 is. */
function natWorld() {
  const STUN_IP = "198.51.100.1", STUN_PORTS = [3478, 3479];
  const nats = new Map(), hosts6 = new Map();
  const deliver = (fromIp, fromPort, toIp, toPort, bytes) => setImmediate(() => {
    if (toIp === STUN_IP && STUN_PORTS.includes(toPort)) deliver(STUN_IP, toPort, fromIp, fromPort, stunAnswer(bytes, fromIp, fromPort));
    else (toIp.includes(":") ? hosts6 : nats).get(toIp)?.(fromIp, fromPort, toPort, bytes);
  });
  return {
    iceServers: STUN_PORTS.map((p) => ({ urls: `stun:${STUN_IP}:${p}` })),
    nat(kind, { v6 = false } = {}) {
      const n = nats.size + 1;
      const ip = `203.0.113.${n}`, ip6 = v6 ? `2001:db8::${n}` : null;
      const byPublic = new Map(), byKey = new Map(), byOwn = new Map();
      let nextPort = 40000;
      nats.set(ip, (fromIp, fromPort, port, bytes) => {
        const m = byPublic.get(port);
        if (m && m.allowed.has(`${fromIp}:${fromPort}`) && !m.socket.closed) m.socket.handler?.(new Uint8Array(bytes), fromIp, fromPort);
      });
      if (ip6) hosts6.set(ip6, (fromIp, fromPort, port, bytes) => {
        const socket = byOwn.get(port);
        if (socket && socket.allowed6.has(`${fromIp}|${fromPort}`) && !socket.closed) socket.handler?.(new Uint8Array(bytes), fromIp, fromPort);
      });
      const platform = {
        ip, ip6, bound: 0, sent: 0,
        addresses: () => [`10.0.0.${n}`, ...(ip6 ? [ip6] : [])],
        async bind() {
          platform.bound++;
          const own = nextPort++;
          const socket = {
            closed: false, handler: null, allowed6: new Set(),
            send(bytes, port, host) {
              if (socket.closed) return;
              platform.sent++;
              if (host.includes(":")) {
                if (!ip6) return;
                socket.allowed6.add(`${host}|${port}`);
                deliver(ip6, own, host, port, Uint8Array.from(bytes));
                return;
              }
              const key = kind === "strict" ? `${own}>${host}:${port}` : own;
              let pub = byKey.get(key);
              if (pub === undefined) {
                pub = own;
                if (kind === "strict") do pub = 1024 + Math.floor(Math.random() * 64512); while (byPublic.has(pub));
                byKey.set(key, pub);
                byPublic.set(pub, { socket, allowed: new Set() });
              }
              byPublic.get(pub).allowed.add(`${host}:${port}`);
              deliver(ip, pub, host, port, Uint8Array.from(bytes));
            },
            onMessage(cb) { socket.handler = cb; },
            close() { socket.closed = true; },
          };
          byOwn.set(own, socket);
          return { port: own, socket };
        },
      };
      return platform;
    },
  };
}

await test("an end whose NAT gives each destination its own port meets a NAT that keeps one, either way round", async () => {
  for (const hardOffers of [true, false]) {
    const world = natWorld();
    const hard = world.nat("strict"), easy = world.nat("moderate");
    const H = udpRealm(rawOver(hard)), E = udpRealm(rawOver(easy));
    const { offer, answer, a, b } = hardOffers ? await negotiate(H, E, world.iceServers) : await negotiate(E, H, world.iceServers);
    const [atHard, atEasy] = hardOffers ? [offer, answer] : [answer, offer];
    assert(atHard.up.some(([tag, text]) => tag === RTC_TAG.CANDIDATE && text === `${hard.ip}:*`),
      "the hard end, its two STUN answers differing, says so");
    assert(!atEasy.up.some(([, text]) => text.endsWith(":*")), "the easy end does not");
    assert(hard.bound === 257 && easy.bound === 1, `only the hard end opened more sockets, ${hard.bound} and ${easy.bound}`);
    const atA = reader(a), atB = reader(b);
    const there = randomBytes(50_000), back = randomBytes(5000);
    a.send(there);
    b.send(back);
    await until(() => atB.length === there.length && atA.length === back.length, 5000, "the bytes");
    assert(atB.bytes().equals(there) && atA.bytes().equals(back), "intact");
    H.close(); E.close();
  }
});

await test("two ends that both give each destination their own port stay apart, and spend nothing trying", async () => {
  const world = natWorld();
  const one = world.nat("strict"), two = world.nat("strict");
  const A = udpRealm(rawOver(one)), B = udpRealm(rawOver(two));
  const offer = await A.open(true, world.iceServers), answer = await B.open(false, world.iceServers);
  const carried = [0, 0];
  const timer = setInterval(() => {
    for (; carried[0] < offer.up.length; carried[0]++) answer.n.down(...offer.up[carried[0]]);
    for (; carried[1] < answer.up.length; carried[1]++) offer.n.down(...answer.up[carried[1]]);
  }, 5);
  await settle(1500);
  clearInterval(timer);
  assert(A.accepted.length === 0 && B.accepted.length === 0, "no path");
  assert(one.bound === 1 && two.bound === 1, "no birthday sockets");
  // The plain punch: a probe each 50 ms to each of a handful of candidates, and no spray.
  assert(one.sent < 300 && two.sent < 300, `no random ports probed, sent ${one.sent} and ${two.sent}`);
  A.close(); B.close();
});

await test("two ends behind strict NATs meet over IPv6, through firewalls that let only replies in", async () => {
  const world = natWorld();
  const one = world.nat("strict", { v6: true }), two = world.nat("strict", { v6: true });
  const A = udpRealm(rawOver(one)), B = udpRealm(rawOver(two));
  const { offer, answer, a, b } = await negotiate(A, B, world.iceServers);
  assert(offer.up.some(([tag, text]) => tag === RTC_TAG.CANDIDATE && text === `[${one.ip6}]:40000`) &&
    answer.up.some(([tag, text]) => tag === RTC_TAG.CANDIDATE && text === `[${two.ip6}]:40000`),
    "each end names its IPv6 address, in brackets");
  assert(one.bound === 1 && two.bound === 1, "no birthday sockets: both ends are hard over IPv4");
  const atA = reader(a), atB = reader(b);
  const there = randomBytes(50_000), back = randomBytes(5000);
  a.send(there);
  b.send(back);
  await until(() => atB.length === there.length && atA.length === back.length, 5000, "the bytes");
  assert(atB.bytes().equals(there) && atA.bytes().equals(back), "intact");
  A.close(); B.close();
});

await test("an IPv6 address is written as RFC 5952 writes it, and read from a candidate only in that shape", async () => {
  const bytes = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
  for (const [hex, text] of [
    ["00000000000000000000000000000000", "::"],
    ["00000000000000000000000000000001", "::1"],
    ["20010db8000000000000000000000001", "2001:db8::1"],
    ["20010db8000000010000000000000001", "2001:db8:0:1::1"],
    ["20010db8000000000001000000000001", "2001:db8::1:0:0:1"],
    ["20010db8000000010001000100010001", "2001:db8:0:1:1:1:1:1"],
    ["fe800000000000000000000000000000", "fe80::"],
  ]) assert(ipv6Text(bytes(hex)) === text, `${hex} is ${text}, got ${ipv6Text(bytes(hex))}`);
  // Against the WHATWG URL serializer, which writes RFC 5952's form, over addresses heavy
  // in zero groups, where the rules bite.
  for (let i = 0; i < 500; i++) {
    const b = new Uint8Array(16);
    for (let g = 0; g < 8; g++) if (Math.random() < 0.4) { b[2 * g] = Math.random() * 256; b[2 * g + 1] = Math.random() * 256; }
    const want = new URL(`http://[${Buffer.from(b).toString("hex").match(/..../g).join(":")}]/`).hostname.slice(1, -1);
    assert(ipv6Text(b) === want, `${want}, got ${ipv6Text(b)}`);
  }
  // The path probes a well-formed IPv6 candidate, and a malformed one ends its negotiation.
  const sentTo = new Set();
  const A = udpRealm(rawOver(recording(sentTo)));
  const good = await A.open(false);
  good.n.down(RTC_TAG.OFFER, "");
  good.n.down(RTC_TAG.CANDIDATE, "[2001:db8::7]:9");
  for (const bad of ["[2001:db8::7]", "2001:db8::7:9", "[2001:DB8::7]:9", "[fe80::1%eth0]:9", "[1:2:3:4:5:6:7:8:9]:9",
    "[::ffff:1.2.3.4]:9", "[1::2::3]:9", "[12345::]:9", "[::1]:0", "[::1]:65536"]) {
    const refused = await A.open(false);
    refused.n.down(RTC_TAG.OFFER, "");
    refused.n.down(RTC_TAG.CANDIDATE, bad);
    assert(refused.closed, `${bad} is refused`);
  }
  await settle(80);
  assert(sentTo.has("2001:db8::7 9") && [...sentTo].every((s) => s === "2001:db8::7 9"),
    `probes go to the IPv6 candidate alone, went to ${[...sentTo]}`);
  assert(!good.closed, "the well-formed one stays open");
  A.close();
});

await test("a Node socket is dual-stack: it hears IPv4 and IPv6, and names each sender by its own bytes", async () => {
  const raw = nodeRawDatagrams();
  const heard = [];
  const a = await raw.bind(() => {}, 1 << 16);
  const b = await raw.bind((batch) => {
    const x = new Uint8Array(batch);
    for (let at = 0; at < x.length;) {
      const n = x[at], ip = x.subarray(at + 1, at + 1 + n), port = (x[at + 1 + n] << 8) | x[at + 2 + n];
      const len = (x[at + 3 + n] << 8) | x[at + 4 + n];
      heard.push(`${n === 4 ? ip.join(".") : ipv6Text(ip)} ${port === a.port} ${x[at + 5 + n]}`);
      at += 5 + n + len;
    }
  }, 1 << 16);
  raw.send(sendOf(a.id, "127.0.0.1", b.port, Uint8Array.of(4)));
  raw.send(sendOf(a.id, "::1", b.port, Uint8Array.of(6)));
  await until(() => heard.length === 2, 2000, "both datagrams");
  raw.close(a.id);
  raw.close(b.id);
  assert(heard.sort().join(",") === "127.0.0.1 true 4,::1 true 6", `heard ${heard}`);
});

await test("a platform batch past one event's size reaches the occupant cut between datagrams", async () => {
  // Native's reader holds what arrives while the loop is busy as one batch, which can run
  // past what one event carries; quic.js reads an event whole into its module's scratch.
  let deliver;
  const raw = { bind: (d) => { deliver = d; return { id: 7, port: 9 }; }, send() {}, close() {}, addresses: () => "" };
  const driver = new TransportHost({ datagrams: raw, suppressLinkLog: true });
  const events = [];
  driver.activate((input) => {
    const { op, args } = readOp(callerOf(joined(input)).body);
    if (op === "datagrams") events.push(args.slice());
    return Promise.resolve(new Uint8Array(0));
  });
  const s = await driver.rawNet().udpBind();
  // 3 MiB of 1400-byte datagrams from 127.0.0.1:9, each numbered in its first 4 bytes.
  const count = 2250, one = 9 + 1400, batch = new Uint8Array(count * one);
  for (let i = 0; i < count; i++) {
    const at = i * one;
    batch.set([4, 127, 0, 0, 1, 0, 9, 1400 >> 8, 1400 & 255], at);
    new DataView(batch.buffer).setUint32(at + 9, i);
  }
  deliver(batch);
  await until(() => events.reduce((n, e) => n + e.length, 0) >= batch.length, 2000, "every datagram");
  const seen = [];
  for (const e of events) {
    const v = new DataView(e.buffer, e.byteOffset);
    let bytes = 0;
    for (let at = 0; at < e.length;) {
      assert(v.getUint32(at) === s.id, "the batch is the socket's");
      const len = v.getUint32(at + 4);
      for (let d = at + 8; d < at + 8 + len; d += one) seen.push(v.getUint32(d + 9));
      bytes += len;
      at += 8 + len;
    }
    assert(bytes <= MAX_LINK_READ_BYTES, `an event carries ${bytes} bytes of datagrams, past ${MAX_LINK_READ_BYTES}`);
  }
  assert(events.length >= 2, `cut into ${events.length} event(s)`);
  assert(seen.length === count && seen.every((n, i) => n === i), "every datagram whole and in order");
});

// ── the transport, over real UDP ─────────────────────────────────────────────

/** A factory that routes nothing and notes what it was asked for. */
function spyChannels(seen) {
  return { connect(dest) { seen.push(dest); return null; }, listen: async (addrs) => addrs.map(() => 0), close() {} };
}

console.log("\nUDP: the transport's move to a UDP path (§12.7)\n");

await test("two nodes linked through the relay move to a UDP path", async (keep) => {
  const relay = new FakeRelay("relay:8080");
  const A = keep(await makeTransportHost({ channels: relay.factory(), datagrams: nodeRawDatagrams() }));
  const B = keep(await makeTransportHost({ channels: relay.factory(), datagrams: nodeRawDatagrams() }));
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(() => relay.splices.length === 1 && relay.splices[0].every((e) => e.dead), 5000, "the splice to be retired");
  const before = relay.spliceBytes;
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(7, 8, 9));
  assert(resp.length === 3 && resp[2] === 9, "a request crosses the UDP path");
  const big = await B.request(A.peerId, PROTO, generatorRequest(1024 * 1024, 7));
  assert(big.length === 1024 * 1024 && big.every((x, i) => x === ((i * 7) & 255)), "and a large answer, intact");
  assert(relay.spliceBytes === before, "and not the relay");
  assert((await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true,
    "`routes` reads the peer as direct at both ends");
});

await test("over a path that loses, repeats and reorders, the transport's records cross intact", async (keep) => {
  const relay = new FakeRelay("relay:8080");
  const net = fabric({ loss: 0.03, dup: 0.02, late: 0.02 });
  const A = keep(await makeTransportHost({ channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.1", false)) }));
  const B = keep(await makeTransportHost({ channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.2", true)) }));
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(async () => (await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true,
    5000, "both to move to the path");
  for (const n of [1024 * 1024, 64 * 1024, 1]) {
    const big = await B.request(A.peerId, PROTO, generatorRequest(n, 11));
    assert(big.length === n && big.every((x, i) => x === ((i * 11) & 255)), `an answer of ${n} bytes, intact`);
  }
});

await test("a data link whose first message is lost twice still comes up, after a stranger's bound", async (keep) => {
  // The client's first piece is lost in its first two flights, so the server reads the first
  // message about 3 s in, past the 2 s an accept from a stranger is given.
  const relay = new FakeRelay("relay:8080");
  const net = fabric({ dropLong: [0, 2] });
  const A = keep(await makeTransportHost({ channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.1", false)) }));
  const B = keep(await makeTransportHost({ channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.2", true)) }));
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(async () => (await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true,
    6000, "both to move to the path");
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(7, 8, 9));
  assert(resp.length === 3 && resp[2] === 9, "a request crosses it");
});

await test("a peer back over TCP while its dead UDP path is still held gets every answer", async (keep) => {
  // A crashed peer sends no CLOSE, so B holds its UDP path until the stream's silence clock
  // runs out. An answer goes back on the link its request came in on, never onto that path.
  const relay = new FakeRelay("relay:8080");
  const net = fabric();
  const loop = new LoopbackChannels();
  const [small, large] = sortedIdentities(2);
  const A = await makeTransportHost({ identity: small, channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.1", false)) });
  const B = keep(await makeTransportHost({
    identity: large, channels: combineChannels(relay.factory(), loop.view()),
    listen: [{ label: "tcp", host: "loopback", port: 0 }], datagrams: rawOver(net.machine("10.0.0.2", true)),
  }));
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(async () => (await routes(B)).get(A.peerId) === true, 5000, "B to route A over the UDP path");
  net.cut();
  A.shell.close();
  const A2 = keep(await makeTransportHost({ identity: small, channels: loop.view() }));
  await A2.addr(B.peerId, `tcp://loopback:${B.driver.portOf("tcp")}`);
  const asks = Array.from({ length: 16 }, (_, i) => A2.request(B.peerId, PROTO, Uint8Array.of(i)));
  const answered = await Promise.race([Promise.all(asks), settle(3000).then(() => null)]);
  assert(answered !== null, "every request is answered, none lost to the dead path");
  assert(answered.every((r, i) => r.length === 1 && r[0] === i), "each with its own answer");
  assert((await routes(B)).get(A.peerId) === true, "while B still holds the dead path");
});

await test("a peer back through the relay while its dead UDP path is still held is offered a new one", async (keep) => {
  // B offers, and still holds a direct link to the peer that crashed, so it would offer
  // nothing: the new link is from another incarnation of A, which ends the old one.
  const relay = new FakeRelay("relay:8080");
  const net = fabric();
  const [small, large] = sortedIdentities(2);
  const B = keep(await makeTransportHost({ identity: small, channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.2", true)) }));
  const A = await makeTransportHost({ identity: large, channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.1", false)) });
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(async () => (await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true,
    5000, "both to move to the path");
  await settle();
  net.cut();
  A.shell.close();
  await settle(100);
  net.dead = false;
  const A2 = keep(await makeTransportHost({ identity: large, channels: relay.factory(), datagrams: rawOver(net.machine("10.0.0.1", false)) }));
  await joinRelay(A2, relayUrl("relay:8080"));
  await transportOp(A2, new OpArgs("addr").blob(Buffer.from(B.peerId, "hex")).blob(new Uint8Array(32)).text("relay+" + relayUrl("relay:8080")));
  await A2.request(B.peerId, PROTO, Uint8Array.of(0));
  await until(async () => (await routes(A2)).get(B.peerId) === true, 5000, "the peer to be on a path again");
  const resp = await B.request(A2.peerId, PROTO, Uint8Array.of(7, 8, 9));
  assert(resp.length === 3 && resp[2] === 9, "B's request crosses the new path, not the dead one");
});

await test("requests held back from the relay do not overflow the path they move to", async (keep) => {
  // The relayed link takes a frame's worth at a time, so most of these still wait when the
  // path comes up. Its queue holds eight frames' worth, a twelfth of them.
  const relay = new FakeRelay("relay:8080");
  const config = { transportConfig: { maxFrameBytes: 64 * 1024 }, datagrams: nodeRawDatagrams() };
  const A = keep(await makeTransportHost({ channels: relay.factory(), ...config }));
  const B = keep(await makeTransportHost({
    channels: relay.factory(), ...config,
    onHostAnswer: (name, answer) => (name === "link/deliver" ? settle(20).then(() => answer) : answer),
  }));
  for (const n of [A, B]) await joinRelay(n, relayUrl("relay:8080"));
  await A.addr(B.peerId, "relay+" + relayUrl("relay:8080"));
  const answers = await Promise.all(Array.from({ length: 100 }, (_, i) => A.requestAsHost(B.peerId, PROTO, new Uint8Array(60_000).fill(i))
    .then((r) => r.length === 60_000 && r[0] === i, () => false)));
  assert(answers.every((right) => right), `every request is answered, ${answers.filter((right) => !right).length} were not`);
  assert((await routes(A)).get(B.peerId) === true, "over the path, which stays up");
});

await test("a peer with no UDP path declines it, and the offering side offers WebRTC next", async (keep) => {
  const relay = new FakeRelay();
  const [small, large] = sortedIdentities(2);
  const seen = [];
  const A = keep(await makeTransportHost({ identity: small, channels: combineChannels(relay.factory(), spyChannels(seen)), datagrams: nodeRawDatagrams() }));
  const B = keep(await makeTransportHost({ identity: large, channels: relay.factory() }));
  await relayLink(A, B);
  await until(() => seen.some((d) => d.startsWith("rtc:offer")), 3000, "a WebRTC offer after the decline");
  assert(!seen.some((d) => d.startsWith("udp:")), "the UDP offer never reached the host's sockets");
  assert((await linkedPeers(A)).includes(B.peerId) && (await routes(A)).get(B.peerId) === false,
    "with neither, the relayed link stays");
});

console.log("\nUDP: a node listening for QUIC, dialed at quic:// (§12.7)\n");

/** A node whose host lends its transport a `udp` listener labelled `quic`, on a port the
 *  OS picks, and that port. */
async function quicListener(opts = {}) {
  const node = await makeTransportHost({
    datagrams: nodeRawDatagrams(), ...opts, listen: [{ label: "quic", host: "0.0.0.0", port: 0, udp: true }],
  });
  return { node, port: node.driver.portOf("quic") };
}

await test("a node dials another at quic://ip:port, with no relay, and the link carries requests both ways", async (keep) => {
  const { node: B, port } = await quicListener();
  keep(B);
  assert(port > 0, "the host reports the port it bound");
  const A = keep(await makeTransportHost({ datagrams: nodeRawDatagrams() }));
  await A.addr(B.peerId, `quic://127.0.0.1:${port}`);
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(7, 8, 9));
  assert(resp.length === 3 && resp[2] === 9, "a request crosses");
  const big = await B.request(A.peerId, PROTO, generatorRequest(1024 * 1024, 5));
  assert(big.length === 1024 * 1024 && big.every((x, i) => x === ((i * 5) & 255)), "and a large one back, intact");
  assert((await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true, "a direct link at both ends");
});

/** What `packet`, a 1-RTT one with a 16-byte connection ID, carries under `secret`, or null
 *  if it does not open: `sealedStream` the other way, for packet numbers below 256. */
function openShort(packet, secret) {
  const kdf = (label) => nodeCrypto.createHmac("sha256", secret).update(label).digest();
  const p = Buffer.from(packet), at = 17;
  const mask = nodeCrypto.createCipheriv("aes-256-ecb", kdf("seedkernel-quic-hp-v1"), null).setAutoPadding(false).update(p.subarray(at + 4, at + 20));
  p[0] ^= mask[0] & 0x1f;
  const end = at + 1 + (p[0] & 3);
  const nonce = kdf("seedkernel-quic-iv-v1").subarray(0, 12);
  for (let i = at; i < end; i++) {
    p[i] ^= mask[1 + i - at];
    nonce[12 - end + i] ^= p[i];
  }
  const gcm = nodeCrypto.createDecipheriv("aes-256-gcm", kdf("seedkernel-quic-key-v1"), nonce).setAAD(p.subarray(0, end)).setAuthTag(p.subarray(-16));
  const plain = gcm.update(p.subarray(end, -16));
  try { gcm.final(); } catch { return null; }
  return plain;
}

await test("a QUIC link seals under the keys its handshake derives, worked out here apart from the transport", async (keep) => {
  // Two nodes that share a wrong key still understand each other, so the far end here is
  // fake-relay.mjs's handshake, with the channel's secrets derived from it below.
  const relay = new FakeRelay(), wire = relay.control(), [far] = relay.controls;
  const net = fabric(), call = quicModule();
  const { port, socket } = await net.machine("10.0.0.2", true).bind();
  const secrets = (th, name) => ["r->i", "i->r"].map((way) =>
    sha256(far.hs.ee, far.hs.pq, relay.secret, th, Buffer.from(`seedkernel-${name}-${way}-v1\0`)));
  let session = null;
  const turn = (opts) => {
    const { up, sends } = quicTurn(call, 1, opts);
    forEachDatagram(sends, (_id, host, to, bytes) => socket.send(bytes, to, host));
    for (const m of up) {
      if (!far.hs) { wire.send(m); continue; }
      session = secrets(sha256(far.hs.th, m), "session");
      turn({ flags: 8, secrets: session });
    }
  };
  wire.onData((w2) => turn({ flags: 4, secrets: secrets(far.hs.th, "channel-handshake"), msgs: [w2] }));
  let opened = false;
  socket.onMessage((bytes, host, from) => {
    opened ||= quicOpen(call, 1, false, addrBytes(host, from));
    turn({ batch: batchOf(host, from, bytes) });
  });

  const A = keep(await makeTransportHost({ datagrams: rawOver(net.machine("10.0.0.1", false)) }));
  await A.addr(relay.key, `quic://10.0.0.2:${port}`);
  const payload = randomBytes(64);
  void A.request(relay.key, PROTO, payload).catch(() => {});
  const sealed = () => net.sniffed.filter((s) => s.to.host === "10.0.0.2" && isShort(s.bytes)).map((s) => s.bytes);
  await until(() => session, 5000, "msg3, under the handshake secrets");
  await until(() => sealed().length > 0, 5000, "the first 1-RTT packet");
  await until(() => sealed().some((p) => openShort(p, session[1])?.includes(payload)), 5000, "the request, under the session key");
});

await test("tiny records on a QUIC link are decoded a turn's worth at a time, all of them, before its close", async (keep) => {
  let turns = 0;
  const { node: B, port } = await quicListener({ onHostCall: (name) => { if (name === "link/turn") turns++; } });
  keep(B);
  const A = await makeTransportHost({ datagrams: nodeRawDatagrams() });
  await A.addr(B.peerId, `quic://127.0.0.1:${port}`);
  await A.request(B.peerId, PROTO, Uint8Array.of(0));
  const N = 150;
  await Promise.all(Array.from({ length: N }, (_, i) => A.sendNoReplyAsHost(B.peerId, PROTO, Uint8Array.of(i))));
  await transportOp(A, new OpArgs("forget").blob(Buffer.from(B.peerId, "hex")));
  await until(async () => (await linkedPeers(B)).length === 0, 5000, "the close");
  const seen = (await B.seen()).slice(1);
  A.shell.close();
  assert(seen.length === N && seen.every((b, i) => b[0] === i), `every record in order, got ${seen.length}`);
  assert(turns > 0, "over more than one turn");
});

await test("several QUIC links with more to decode at once each get their turns", async (keep) => {
  // What the listener hears is held back until every record is sent, and then comes as one
  // read, so all four links wait for a turn together.
  const raw = nodeRawDatagrams();
  let held = null;
  let hear;
  const datagrams = {
    ...raw,
    bind: (deliver, ...rest) => {
      hear = deliver;
      return raw.bind((batch) => { if (held) held.push(batch); else deliver(batch); }, ...rest);
    },
  };
  const { node: B, port } = await quicListener({ datagrams });
  keep(B);
  const LINKS = 4, N = 300;
  const dialers = await Promise.all(Array.from({ length: LINKS }, async () => {
    const A = keep(await makeTransportHost({ datagrams: nodeRawDatagrams() }));
    await A.addr(B.peerId, `quic://127.0.0.1:${port}`);
    await A.request(B.peerId, PROTO, Uint8Array.of(0));
    return A;
  }));
  held = [];
  await Promise.all(dialers.flatMap((A) => Array.from({ length: N }, () => A.sendNoReplyAsHost(B.peerId, PROTO, Uint8Array.of(1)))));
  await settle();
  const all = Buffer.concat(held);
  held = null;
  hear(all);
  await until(async () => (await B.seen()).length === LINKS * (N + 1), 5000, "every record of every link");
});

await test("a transport that asks for turns without end is sent one at a time", async () => {
  const driver = new TransportHost({ suppressLinkLog: true });
  const net = driver.rawNet();
  let turns = 0;
  driver.activate(async () => {
    // Asked for while one is entered, the next still comes.
    if (++turns < 3) for (let i = 0; i < 1000; i++) net.turn();
    return new Uint8Array(0);
  });
  for (let i = 0; i < 1000; i++) net.turn();
  assert(turns === 0, "none within the turn that asked");
  await settle();
  driver.close();
  assert(turns === 3, `one for each turn that asked, got ${turns}`);
});

await test("a node back at quic:// while its dead connection is still held is the only one routed to", async (keep) => {
  // A crashed dialer sends no CLOSE, so B holds its connection beside the new process's,
  // until the new link, from another incarnation, ends it.
  const { node: B, port } = await quicListener();
  keep(B);
  const identity = generateKeyPair();
  // The sockets A binds, so the crash can drop them without A hearing of it.
  const raw = nodeRawDatagrams(), bound = [];
  const A = await makeTransportHost({
    identity,
    datagrams: { ...raw, bind: async (...a) => { const s = await raw.bind(...a); bound.push(s.id); return s; } },
  });
  await A.addr(B.peerId, `quic://127.0.0.1:${port}`);
  await A.request(B.peerId, PROTO, Uint8Array.of(0));
  for (const id of bound) raw.close(id);
  A.shell.close();
  const A2 = keep(await makeTransportHost({ identity, datagrams: nodeRawDatagrams() }));
  await A2.addr(B.peerId, `quic://127.0.0.1:${port}`);
  await A2.request(B.peerId, PROTO, Uint8Array.of(0));
  await settle();
  const asks = Array.from({ length: 16 }, (_, i) => B.request(A2.peerId, PROTO, Uint8Array.of(i)));
  const answered = await Promise.race([Promise.all(asks), settle(3000).then(() => null)]);
  assert(answered !== null && answered.every((r, i) => r[0] === i), "every request of B's is answered, none lost to the dead connection");
});

await test("one listening socket takes many nodes at once, each on its own connection", async (keep) => {
  const { node: B, port } = await quicListener();
  keep(B);
  const dialers = [];
  for (let i = 0; i < 4; i++) dialers.push(keep(await makeTransportHost({ datagrams: nodeRawDatagrams() })));
  for (const A of dialers) await A.addr(B.peerId, `quic://127.0.0.1:${port}`);
  const answers = await Promise.all(dialers.map((A, i) => A.request(B.peerId, PROTO, generatorRequest(256 * 1024, i + 1))));
  assert(answers.every((a, i) => a.length === 256 * 1024 && a.every((x, j) => x === ((j * (i + 1)) & 255))), "every node's answer, intact");
  assert((await linkedPeers(B)).length === 4, "four links on the one socket");
});

await test("a gated listener answers only a dialer that holds its contact secret", async (keep) => {
  const { node: B, port } = await quicListener({ contactSecret: "key" });
  keep(B);
  const secret = await transportOp(B, new OpArgs("contact"));
  const stranger = keep(await makeTransportHost({ datagrams: nodeRawDatagrams() }));
  await stranger.addr(B.peerId, `quic://127.0.0.1:${port}`);
  let refused = false;
  await stranger.request(B.peerId, PROTO, Uint8Array.of(1), 3000).catch(() => { refused = true; });
  assert(refused && (await linkedPeers(B)).length === 0, "a dialer without the secret is never linked");
  const friend = keep(await makeTransportHost({ datagrams: nodeRawDatagrams() }));
  await friend.addr(B.peerId, `quic://127.0.0.1:${port}`, secret);
  const resp = await friend.request(B.peerId, PROTO, Uint8Array.of(4));
  assert(resp.length === 1 && resp[0] === 4, "one with it is answered");
});

/** A stranger with a socket of its own that answers listener `port`'s Retry with a msg1
 *  that opens under nothing, then waits, as QUIC path `id` of module `call`: its socket,
 *  and `closed()`, whether what it has heard since closed its connection. */
async function stranger(call, id, port) {
  const socket = createSocket("udp4");
  await new Promise((r) => socket.bind(0, "127.0.0.1", r));
  const out = (sends) => forEachDatagram(sends, (_id, _host, _port, bytes) => socket.send(bytes, port, "127.0.0.1"));
  const retry = new Promise((r) => socket.once("message", r));
  assert(quicOpen(call, id, true, addrBytes("127.0.0.1", port)), `stranger ${id} opened`);
  out(quicTurn(call, id, { msgs: [new Uint8Array(1233)] }).sends);
  out(quicTurn(call, id, { batch: batchOf("127.0.0.1", port, await retry) }).sends);
  const heard = [];
  socket.on("message", (m) => heard.push(batchOf("127.0.0.1", port, m)));
  return { socket, closed: () => heard.length > 0 && (quicTurn(call, id, { batch: Buffer.concat(heard.splice(0)) }).events & 2) !== 0 };
}

await test("strangers holding every half-open connection cannot keep out a dialer that has the secret", async (keep) => {
  // Each stranger answers the listener's Retry, so its address is real, then sends a msg1
  // that opens under nothing and waits. The per-source cap and the stranger deadline are
  // raised here, as 64 sources and slow ones would have them.
  const { node: B, port } = await quicListener({
    contactSecret: "key", transportHalfOpen: { perSource: 1000 }, transportConfig: { unverifiedTimeoutMs: 60_000 },
  });
  keep(B);
  const call = quicModule(), strangers = [];
  try {
    for (let id = 1; id <= 64; id++) strangers.push(await stranger(call, id, port));
    await settle(500);
    const secret = await transportOp(B, new OpArgs("contact"));
    const friend = keep(await makeTransportHost({ datagrams: nodeRawDatagrams() }));
    await friend.addr(B.peerId, `quic://127.0.0.1:${port}`, secret);
    const resp = await friend.request(B.peerId, PROTO, Uint8Array.of(5), 5000).catch(() => null);
    assert(resp !== null && resp[0] === 5, "the dialer with the secret is answered, the oldest stranger evicted");
  } finally {
    for (const s of strangers) s.socket.close();
  }
});

await test("strangers arriving after a dialer whose msg1 opened do not evict it", async (keep) => {
  // The dialer hears the listener's Retry and then nothing, until every stranger is in:
  // its msg1 opened, under the secret, and its link waits for msg3.
  const { node: B, port } = await quicListener({
    contactSecret: "key", transportHalfOpen: { perSource: 1000 },
    transportConfig: { unverifiedTimeoutMs: 60_000, handshakeTimeoutMs: 60_000 },
  });
  keep(B);
  const raw = nodeRawDatagrams();
  let deaf = true;
  const datagrams = {
    ...raw,
    bind(deliver, ...rest) {
      let heard = 0;
      return raw.bind((batch) => { if (heard++ === 0 || !deaf) deliver(batch); }, ...rest);
    },
  };
  const secret = await transportOp(B, new OpArgs("contact"));
  const friend = keep(await makeTransportHost({ datagrams, transportConfig: { handshakeTimeoutMs: 60_000 } }));
  await friend.addr(B.peerId, `quic://127.0.0.1:${port}`, secret);
  const resp = friend.request(B.peerId, PROTO, Uint8Array.of(6), 20_000).catch(() => null);
  await settle(300);
  const call = quicModule(), strangers = [];
  try {
    for (let id = 1; id <= 65; id++) strangers.push(await stranger(call, id, port));
    await settle(200);
    assert(strangers[0].closed(), "the oldest stranger was evicted");
    deaf = false;
    const r = await resp;
    assert(r !== null && r[0] === 6, "the dialer whose msg1 opened is answered once it hears again");
  } finally {
    for (const s of strangers) s.socket.close();
  }
});

await test("a stranger the per-source cap refuses evicts no one", async (keep) => {
  const { node: B, port } = await quicListener({
    transportHalfOpen: { perSource: 64 }, transportConfig: { unverifiedTimeoutMs: 60_000 },
  });
  keep(B);
  const call = quicModule(), strangers = [];
  try {
    for (let id = 1; id <= 65; id++) strangers.push(await stranger(call, id, port));
    await settle(300);
    assert(!strangers.some((s) => s.closed()), "every stranger the cap let in still waits");
  } finally {
    for (const s of strangers) s.socket.close();
  }
});

await test("a udp listener binds every address, and one whose port is taken fails the node's start", async () => {
  let refused = "";
  try { new TransportHost({ listen: [{ label: "quic", host: "127.0.0.1", port: 0, udp: true }] }); } catch (e) { refused = e.message; }
  assert(refused.includes("binds every address"), "a udp listener on one address is refused");
  const { node: first, port } = await quicListener();
  let failed = "";
  await makeTransportHost({ datagrams: nodeRawDatagrams(), listen: [{ label: "quic", host: "0.0.0.0", port, udp: true }] })
    .catch((e) => { failed = e.message; });
  first.shell.close();
  assert(failed.includes("cannot bind udp listener quic"), `a taken port fails the start: ${failed}`);
});

await test("a udp listener is bound afresh, on its port, for each occupant that takes link", async () => {
  const probe = createSocket("udp4");
  await new Promise((r) => probe.bind(0, r));
  const port = probe.address().port;
  probe.close();
  const driver = new TransportHost({ datagrams: nodeRawDatagrams(), suppressLinkLog: true, listen: [{ label: "quic", host: "0.0.0.0", port, udp: true }] });
  const heard = [[], []];
  const occupant = (i) => (parts) => { const input = joined(parts); heard[i].push(new TextDecoder().decode(input.subarray(34, 34 + input[33]))); return Promise.resolve(new Uint8Array()); };
  try {
    driver.activate(occupant(0));
    await driver.start();
    assert(driver.portOf("quic") === port && heard[0].includes("listening"), "the first occupant is told of its socket");
    driver.activate(occupant(1));
    await until(() => heard[1].includes("listening"), 2000, "the next occupant's listening event");
    assert(heard[1].length === 1, "the next occupant gets the port again, its predecessor's socket closed");
  } finally {
    driver.close();
  }
});

await test("a stranger's first Initial is answered with a Retry, and only one that echoes it from that address is let in", async (keep) => {
  const { node: B, port } = await quicListener();
  keep(B);
  const client = quicModule();
  const sock = createSocket("udp4");
  await new Promise((r) => sock.bind(0, "127.0.0.1", r));
  const heard = [];
  sock.on("message", (m) => heard.push(new Uint8Array(m)));
  const peer = Uint8Array.of(4, 127, 0, 0, 1, port >> 8, port & 255);
  const open = new Uint8Array(1 + 4 + 1 + 8 + 32 + 4 + peer.length);
  open[0] = 1; open[4] = 1; open[5] = 1;
  new DataView(open.buffer).setFloat64(6, performance.now());
  open.set(randomBytes(32), 14);
  open.set(peer, 50);
  assert(client(open)[0] === 1, "the client path opens");
  /** One turn of the client's, with `got` (from B) in, its datagrams to B sent. */
  const turn = (got = []) => {
    const batch = got.flatMap((g) => [...peer.subarray(0, 5), port >> 8, port & 255, g.length >> 8, g.length & 255, ...g]);
    const t = new Uint8Array(18 + 1 + 4 + (batch.length ? 4 + batch.length : 0));
    t[0] = 2; t[4] = 1;
    new DataView(t.buffer).setFloat64(5, performance.now());
    if (batch.length) { new DataView(t.buffer).setUint32(23, batch.length); t.set(batch, 27); }
    const a = client(t);
    const v = new DataView(a.buffer);
    let at = 22 + v.getUint32(13) + v.getUint32(17) + 4 * a[21];
    while (at < a.length) {
      const end = at + 8 + v.getUint32(at + 4);
      for (let d = at + 8; d < end;) {
        const n = a[d], len = v.getUint16(d + 1 + n + 2);
        sock.send(a.subarray(d + 1 + n + 4, d + 1 + n + 4 + len), port, "127.0.0.1");
        d += 1 + n + 4 + len;
      }
      at = end;
    }
  };
  turn();
  await until(() => heard.length > 0, 2000, "an answer to the Initial");
  assert((heard[0][0] & 0xf0) === 0xf0, "the answer is a Retry");
  assert((await linkedPeers(B)).length === 0, "and the listener holds nothing for it");
  const retry = heard.splice(0);
  turn(retry);
  await until(() => heard.length > 0, 2000, "an answer to the Initial with its token");
  assert((heard[0][0] & 0xf0) === 0xc0, "which is the server's Initial: the token let it in");
  sock.close();
});

summary("UDP");
