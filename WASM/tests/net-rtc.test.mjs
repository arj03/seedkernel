// WebRTC (§12.7): the host's `rtc:` socket seam, which holds the RTCPeerConnection and
// passes the W3C operations through as bytes, and the transport bundle's side: the move
// from a relayed link to WebRTC, signaled over that link, who offers, the negotiation
// links and their bounds. The seam is tested with stub peer connections (the platform
// global is referenced only inside `connect`, so it runs under Node), the transport with
// the in-process relay (fake-relay.mjs) and a fake WebRTC world whose data channels are
// loopback pairs. Run after `npm run build`.

import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readFileSync } from "node:fs";
import { importBuilt, testkit } from "./testkit.mjs";
import { FakeRelay, relayUrl } from "./fake-relay.mjs";
import {
  makeTransportHost, until, linkedPeers, transportOp, OpArgs, PROTO, generateKeyPair,
} from "./transport-harness.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const imp = importBuilt(root);
const { RtcChannel, RtcNetwork, RTC_CHUNK_BYTES, RTC_TAG } = await imp("build/services/net-rtc.js");
const { combineChannels } = await imp("build/services/socket-seam.js");
const { readHostBlob } = await imp("build/host/host-blob.js");
/** The transport a page runs: the web host blob's, without the UDP parts. */
const webTransport = readHostBlob(new Uint8Array(readFileSync(join(root, "build/host-web.skb")))).transport;

const { test, assert, summary } = testkit();
const enc = new TextEncoder(), dec = new TextDecoder();
const settle = (ms = 50) => new Promise((r) => setTimeout(r, ms));
const msg = (tag, text = "") => {
  const b = enc.encode(text);
  const out = new Uint8Array(1 + b.length);
  out[0] = tag;
  out.set(b, 1);
  return out;
};

// ── the socket seam, over stubs ──────────────────────────────────────────────

/** Listeners by type, several per type as the platform allows. */
function emitter() {
  const on = new Map();
  return {
    addEventListener(type, cb) { (on.get(type) ?? on.set(type, []).get(type)).push(cb); },
    emit(type, ev = {}) { for (const cb of on.get(type) ?? []) cb(ev); },
  };
}

function stubDataChannel(opts) {
  const e = emitter();
  return { ...e, opts, binaryType: "", bufferedAmount: 0, sent: [], closed: false,
    send(b) { this.sent.push(Uint8Array.from(b)); }, close() { this.closed = true; } };
}

function stubPeerConnection() {
  const e = emitter();
  const pc = {
    ...e, calls: [], localDescription: null, connectionState: "new", closed: false, dc: null,
    createDataChannel(label, opts) { this.dc = stubDataChannel(opts); return this.dc; },
    async setLocalDescription() {
      const type = this.calls.some((c) => c[0] === "remote" && c[1] === "offer") ? "answer" : "offer";
      this.calls.push(["local", type]);
      this.localDescription = { type, sdp: `sdp-${type}` };
    },
    async setRemoteDescription(d) { this.calls.push(["remote", d.type, d.sdp]); },
    async addIceCandidate(c) { this.calls.push(["candidate", c]); },
    restartIce() { this.calls.push(["restart"]); },
    close() { this.closed = true; },
  };
  return pc;
}

/** One seam and the links it hands the driver, recorded. */
async function seam() {
  const pcs = [];
  const net = new RtcNetwork({ peerConnectionFactory: () => { const pc = stubPeerConnection(); pcs.push(pc); return pc; } });
  const accepted = [];
  await net.listen([], (channel, arrival) => accepted.push({ channel, arrival }));
  const open = (dest) => {
    const link = net.connect(dest);
    if (!link) return null;
    const up = [];
    let closed = 0;
    link.onData((b) => up.push([b[0], dec.decode(b.subarray(1))]));
    link.onClose(() => { closed++; });
    return { link, up, pc: pcs[pcs.length - 1], closed: () => closed };
  };
  return { net, pcs, accepted, open };
}

console.log("\nWebRTC: the rtc: socket seam (§12.7)\n");

await test("only rtc:offer and rtc:answer route, with an optional JSON configuration", async () => {
  const { net, pcs, open } = await seam();
  for (const dest of ["ws://relay:1/room", "rtc:", "rtc:offerx", "rtc:offer?{bad", "rtc:answer?[1]"]) {
    assert(open(dest) === null, `${dest} must be no route`);
  }
  assert(pcs.length === 0, "an unrouted destination must not allocate a peer connection");
  assert(open("rtc:offer") && open(`rtc:answer?${JSON.stringify({ iceServers: [{ urls: "stun:x" }] })}`),
    "both roles route, with or without a configuration");
  assert(pcs.length === 2 && pcs.every((pc) => pc.dc.opts.negotiated === true && pc.dc.opts.id === 0),
    "every peer connection carries the one pre-agreed data channel, so neither side is the dialer");
  net.close();
  assert(pcs.every((pc) => pc.closed), "closing the factory closes every peer connection");
});

await test("the data link is announced once its channel opens, naming the negotiation link", async () => {
  const { net, accepted, open } = await seam();
  const n = open("rtc:offer");
  await settle(5);
  assert(accepted.length === 0, "no data link before the channel opens");
  n.pc.dc.emit("open");
  assert(accepted.length === 1 && accepted[0].arrival.via === n.link,
    "the open channel is announced with the negotiation link as its via");
  assert(accepted[0].channel.stream === true, "the data link is a byte stream the occupant frames");
  net.close();
});

await test("only the offering side offers; the answering side answers what it is given", async () => {
  const { net, open } = await seam();
  const offerer = open("rtc:offer");
  const answerer = open("rtc:answer");
  offerer.pc.emit("negotiationneeded");
  answerer.pc.emit("negotiationneeded");
  await settle(5);
  assert(offerer.up.length === 1 && offerer.up[0][0] === RTC_TAG.OFFER && offerer.up[0][1] === "sdp-offer",
    "the offering side's negotiationneeded goes up as its local offer");
  assert(answerer.up.length === 0, "the answering side never offers");

  answerer.link.send(msg(RTC_TAG.OFFER, "their-offer"));
  await settle(5);
  assert(answerer.up.length === 1 && answerer.up[0][0] === RTC_TAG.ANSWER, "a remote offer is answered");
  assert(answerer.pc.calls[0][0] === "remote" && answerer.pc.calls[0][2] === "their-offer",
    "the offer reaches the platform verbatim");
  let refused = false;
  try { offerer.link.send(msg(RTC_TAG.OFFER, "x")); } catch { refused = true; }
  assert(refused, "an offer for the offering side is refused, not applied");
  net.close();
});

await test("a candidate gathered before its description goes up after it", async () => {
  const { net, open } = await seam();
  const n = open("rtc:offer");
  const cand = (c) => ({ candidate: { toJSON: () => ({ candidate: c, sdpMid: "0", sdpMLineIndex: 0 }) } });
  n.pc.emit("icecandidate", cand("candidate:early"));
  n.pc.emit("negotiationneeded");
  await settle(5);
  n.pc.emit("icecandidate", cand("candidate:late"));
  assert(n.up.map((u) => u[0]).join() === [RTC_TAG.OFFER, RTC_TAG.CANDIDATE, RTC_TAG.CANDIDATE].join(),
    `the description must lead its candidates, got ${JSON.stringify(n.up)}`);
  assert(n.up[1][1].startsWith("candidate:early\0") && n.up[2][1].startsWith("candidate:late\0"),
    "held candidates keep their order");
  net.close();
});

await test("guest writes apply in order, and what waits is outbound custody", async () => {
  const { net, open } = await seam();
  const n = open("rtc:answer");
  let release;
  const gate = new Promise((r) => { release = r; });
  const setRemote = n.pc.setRemoteDescription;
  n.pc.setRemoteDescription = async function (d) { await gate; return setRemote.call(this, d); };
  const offer = msg(RTC_TAG.OFFER, "o");
  const cand = msg(RTC_TAG.CANDIDATE, "candidate:1\0" + "0\0" + "0\0" + "uf");
  n.link.send(offer);
  n.link.send(cand);
  await settle(5);
  assert(n.pc.calls.length === 0, "a candidate must not overtake the description it belongs to");
  assert(n.link.buffered() === offer.length + cand.length, "unapplied writes are the link's backlog");
  release();
  await settle(5);
  assert(n.pc.calls.map((c) => c[0]).join() === "remote,local,candidate", "applied in the order written");
  assert(n.pc.calls[2][1].sdpMLineIndex === 0 && n.pc.calls[2][1].usernameFragment === "uf",
    "the candidate's fields survive");
  assert(n.link.buffered() === 0, "the backlog drains as the platform answers");
  for (const bad of [msg(RTC_TAG.CANDIDATE, "c\0\0-1\0"), msg(RTC_TAG.CANDIDATE, "only-one-field"), msg(0x7a), new Uint8Array(0)]) {
    let threw = false;
    try { n.link.send(bad); } catch { threw = true; }
    assert(threw, `a malformed write is refused: ${JSON.stringify([...bad])}`);
  }
  n.link.send(msg(RTC_TAG.RESTART));
  assert(n.pc.calls.at(-1)[0] === "restart", "a restart reaches the platform");
  net.close();
});

await test("the connection ending closes both links; closing the negotiation closes the data link", async () => {
  const { net, accepted, open } = await seam();
  const a = open("rtc:offer");
  a.pc.dc.emit("open");
  let dataClosed = 0;
  accepted[0].channel.onClose(() => { dataClosed++; });
  a.pc.connectionState = "failed";
  a.pc.emit("connectionstatechange");
  assert(a.up.at(-1)[0] === RTC_TAG.STATE && a.up.at(-1)[1] === "failed", "the state goes up first");
  assert(a.closed() === 1 && dataClosed === 1 && a.pc.closed, "a failed connection ends both links and the pc");

  const b = open("rtc:answer");
  b.pc.dc.emit("open");
  let bData = 0;
  accepted[1].channel.onClose(() => { bData++; });
  b.link.close();
  assert(bData === 1 && b.pc.closed && b.pc.dc.closed, "a closed negotiation takes its data link down, heard by its owner");
  net.close();
});

await test("RtcChannel exposes a length-framed stream and caps physical messages", async () => {
  const dc = stubDataChannel({});
  const channel = new RtcChannel(dc);
  assert(channel.stream === true, "RTC bytes are a byte duplex the guest must frame itself");
  dc.emit("open");
  const bytes = new Uint8Array(RTC_CHUNK_BYTES * 2 + 7).fill(0x5a);
  channel.send(bytes);
  assert(dc.sent.length === 3, `a two-chunk-plus-tail write must make 3 messages, got ${dc.sent.length}`);
  assert(dc.sent[0].length === RTC_CHUNK_BYTES && dc.sent[1].length === RTC_CHUNK_BYTES && dc.sent[2].length === 7,
    `physical messages must be capped at ${RTC_CHUNK_BYTES} bytes`);
  assert(dc.sent.every((part) => part.every((byte) => byte === 0x5a)), "chunking must preserve every byte");
  channel.close();
});

await test("RtcChannel fails closed when a chunked write throws after a prefix", async () => {
  let writes = 0, closes = 0, failed = 0;
  const dc = stubDataChannel({});
  dc.send = () => { writes++; if (writes === 2) throw new Error("SCTP buffer full"); };
  dc.close = () => { closes++; };
  const channel = new RtcChannel(dc);
  channel.onClose(() => { failed++; });
  dc.emit("open");
  channel.send(new Uint8Array(RTC_CHUNK_BYTES * 2 + 1));
  assert(writes === 2, `the throwing second chunk must stop the write, got ${writes} attempts`);
  assert(closes === 1 && failed === 1, "a partial RTC write must close and fail the channel exactly once");
});

// ── the transport: a relayed link moving to WebRTC ────────────────────────────

class FakeWebRtc {
  hold = null; // a promise no negotiation starts before, for a test that sets the scene first
  pcs = new Map();
  made = [];
  next = 1;
  factory = (config) => {
    const world = this;
    const e = emitter();
    const id = this.next++;
    const pc = {
      ...e, id, config, peer: null, closed: false, connectionState: "new", localDescription: null, remote: null, dc: null,
      candidates: [],
      createDataChannel() {
        const d = emitter();
        const dc = { ...d, binaryType: "", bufferedAmount: 0, peer: null, open: false, closed: false,
          send(b) { const p = this.peer; const copy = Uint8Array.from(b).buffer; queueMicrotask(() => { if (p && !p.closed) p.emit("message", { data: copy }); }); },
          close() { if (this.closed) return; this.closed = true; const p = this.peer; queueMicrotask(() => { this.emit("close"); if (p && !p.closed) p.close(); }); } };
        this.dc = dc;
        Promise.resolve(world.hold).then(() => e.emit("negotiationneeded"));
        return dc;
      },
      async setLocalDescription() {
        const type = this.remote?.type === "offer" ? "answer" : "offer";
        this.localDescription = { type, sdp: `fake:${id}` };
        queueMicrotask(() => e.emit("icecandidate", { candidate: { toJSON: () => ({ candidate: `candidate:${id}`, sdpMid: "0", sdpMLineIndex: 0 }) } }));
        world.maybeConnect(this);
      },
      async setRemoteDescription(d) {
        this.remote = d;
        this.peer = world.pcs.get(Number(d.sdp.slice(5)));
        world.maybeConnect(this);
      },
      async addIceCandidate(c) { this.candidates.push(c.candidate); },
      restartIce() {},
      close() { if (this.closed) return; this.closed = true; this.dc?.close(); },
    };
    this.pcs.set(id, pc);
    this.made.push(pc);
    return pc;
  };
  maybeConnect(pc) {
    const other = pc.peer;
    if (!other || other.peer !== pc || !pc.localDescription || !other.localDescription || pc.connectionState === "connected") return;
    for (const p of [pc, other]) p.connectionState = "connected";
    pc.dc.peer = other.dc;
    other.dc.peer = pc.dc;
    setTimeout(() => {
      for (const p of [pc, other]) { p.emit("connectionstatechange"); p.dc.emit("open"); }
    }, 5);
  }
}


const joinRelay = (node, url) => transportOp(node, new OpArgs("relay").text(url));

/** How `node` reaches each linked peer (`routes`): peer hex to whether the link is direct. */
async function routes(node) {
  const bytes = await transportOp(node, new OpArgs("routes"));
  const out = new Map();
  for (let off = 0; off + 33 <= bytes.length; off += 33) {
    out.set(Buffer.from(bytes.slice(off, off + 32)).toString("hex"), bytes[off + 32] === 1);
  }
  return out;
}

/** A node whose sockets are the relay and the fake world, and nothing else. `made` lists
 *  the peer connections this node opened. */
async function rtcNode(relay, world, opts = {}) {
  const made = [];
  const factory = (config) => { const pc = world.factory(config); made.push(pc); return pc; };
  const channels = combineChannels(relay.factory(), new RtcNetwork({ peerConnectionFactory: factory }));
  const node = await makeTransportHost({ channels, ...opts });
  node.made = made;
  return node;
}

/** Nodes in key order, so a test knows which one offers (the smaller key). */
function sortedIdentities(n) {
  return Array.from({ length: n }, () => generateKeyPair())
    .sort((a, b) => Buffer.compare(Buffer.from(a.publicKey), Buffer.from(b.publicKey)));
}

/** Register both on `relay` and link `a` to `b` through it. */
async function relayLink(a, b, origin = relayUrl("relay")) {
  for (const n of [a, b]) await joinRelay(n, origin);
  await transportOp(a, new OpArgs("addr").blob(Buffer.from(b.peerId, "hex")).blob(new Uint8Array(32)).text("relay+" + origin));
  await a.request(b.peerId, PROTO, Uint8Array.of(0));
}

await test("two nodes linked through the relay move to WebRTC", async (keep) => {
  const relay = new FakeRelay("relay:8080"), world = new FakeWebRtc();
  const A = keep(await rtcNode(relay, world));
  const B = keep(await rtcNode(relay, world));
  await relayLink(A, B, relayUrl("relay:8080"));
  await until(async () => (await linkedPeers(A)).includes(B.peerId) && (await linkedPeers(B)).includes(A.peerId),
    4000, "the link");
  await until(() => relay.splices.length === 1 && relay.splices[0].every((e) => e.dead), 4000, "the splice to be retired");
  assert(world.made.length === 2, `one peer connection per side, got ${world.made.length}`);
  assert(world.made.every((pc) => pc.candidates.length >= 1), "candidates went over the relayed link and in");
  assert(world.made.every((pc) => pc.config?.iceServers?.map((s) => s.urls).join() === "stun:relay:3478,stun:relay:3479"),
    "each asks the relay it met its peer through for its address, and no one else");
  const before = relay.spliceBytes;
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(7, 8, 9));
  assert(resp.length === 3 && resp[2] === 9, "a request crosses the data channel");
  assert(relay.spliceBytes === before, "and not the relay");
  assert((await routes(A)).get(B.peerId) === true && (await routes(B)).get(A.peerId) === true,
    "`routes` reads the peer as direct at both ends");
});

await test("the web transport, with no UDP parts, moves to WebRTC, with another and with a full one", async (keep) => {
  const relay = new FakeRelay(), world = new FakeWebRtc();
  const W1 = keep(await rtcNode(relay, world, { transportBlob: webTransport }));
  const W2 = keep(await rtcNode(relay, world, { transportBlob: webTransport }));
  const F = keep(await rtcNode(relay, world));
  for (const [a, b] of [[W1, W2], [W1, F]]) {
    await relayLink(a, b);
    await until(async () => (await routes(a)).get(b.peerId) === true && (await routes(b)).get(a.peerId) === true,
      4000, "the move to WebRTC");
    const before = relay.spliceBytes;
    const resp = await a.request(b.peerId, PROTO, Uint8Array.of(5));
    assert(resp[0] === 5 && relay.spliceBytes === before, "a request crosses the data channel, not the relay");
  }
});

await test("WebRTC runs without contact secrets: a callee offers to a caller it holds no secret for", async (keep) => {
  const relay = new FakeRelay(), world = new FakeWebRtc();
  const [small, large] = sortedIdentities(2);
  // The smaller key is the callee, so it offers. The caller advertises nothing, so its own
  // secret never reaches the callee, and the data link must not need it.
  const calleeSecret = new Uint8Array(32).fill(3);
  const B = keep(await rtcNode(relay, world, { identity: small, contactSecret: calleeSecret }));
  const A = keep(await rtcNode(relay, world, { identity: large, contactSecret: new Uint8Array(32).fill(4) }));
  await joinRelay(B, relayUrl("relay"));
  await transportOp(A, new OpArgs("addr").blob(Buffer.from(B.peerId, "hex")).blob(calleeSecret).text("relay+" + relayUrl("relay")));
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(1));
  assert(resp[0] === 1, "the relayed link carries a request");
  await until(() => relay.splices.length === 1 && relay.splices[0].every((e) => e.dead), 4000, "the move to WebRTC");
  assert(B.made.length === 1 && A.made.length === 1, "the callee offered, the caller answered");
  const before = relay.spliceBytes;
  const back = await B.request(A.peerId, PROTO, Uint8Array.of(2));
  assert(back[0] === 2 && relay.spliceBytes === before, "the peers talk over the data channel");
});

await test("a negotiation's signals keep their order across two relayed links", async (keep) => {
  // Two splices, one slow, either way round: a candidate sent on the fast one would pass
  // the offer it belongs to on the slow one, and be dropped for want of it.
  for (const slow of [0, 1]) {
    const relay = new FakeRelay(), world = new FakeWebRtc();
    let release;
    world.hold = new Promise((r) => { release = r; });
    const [small, large] = sortedIdentities(2);
    const A = keep(await rtcNode(relay, world, { identity: small, transportConfig: { connsPerPeer: 2 } }));
    const B = keep(await rtcNode(relay, world, { identity: large }));
    await relayLink(A, B);
    await until(() => relay.splices.length === 2, 4000, "both splices");
    await settle(100);
    for (const end of relay.splices[slow]) end.delay = 40;
    release();
    await until(() => relay.splices.every((pair) => pair.every((e) => e.dead)), 4000, "the move to WebRTC");
    assert(world.made.length === 2 && world.made.every((pc) => pc.candidates.length >= 1),
      `with splice ${slow} slow, each side's candidates still follow its description in`);
  }
});

await test("a peer without WebRTC declines, and the relayed link stays", async (keep) => {
  const relay = new FakeRelay(), world = new FakeWebRtc();
  const [small, large] = sortedIdentities(2);
  const A = keep(await rtcNode(relay, world, { identity: small }));
  // The larger key answers, and has no rtc: socket factory at all.
  const B = keep(await makeTransportHost({ identity: large, channels: relay.factory() }));
  await relayLink(A, B);
  await until(async () => (await linkedPeers(A)).includes(B.peerId), 4000, "the relayed link");
  await until(() => A.made.length === 1 && A.made[0].closed, 2000, "the declined offer to be dropped");
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(1));
  assert(resp[0] === 1, "requests keep crossing the relay");
  assert(relay.splices[0].every((e) => !e.dead), "the splice stays up");
  assert((await routes(A)).get(B.peerId) === false && (await routes(B)).get(A.peerId) === false,
    "`routes` reads the peer as relayed at both ends");
});

await test("a peer that signals faster than its negotiation takes them loses it, and the queue stays bounded", async (keep) => {
  const relay = new FakeRelay(), world = new FakeWebRtc();
  const [small, big] = sortedIdentities(2);
  // A, the offerer, trickles far more candidate text than a path needs, while B's answering
  // peer connection is still opening, so everything after the offer queues at B.
  const flood = "x".repeat(8 * 1024);
  const flooding = {
    factory: (config) => {
      const pc = world.factory(config);
      const describe = pc.setLocalDescription.bind(pc);
      pc.setLocalDescription = async () => {
        await describe();
        for (let i = 0; i < 64; i++) {
          pc.emit("icecandidate", { candidate: { toJSON: () => ({ candidate: flood, sdpMid: "0", sdpMLineIndex: 0 }) } });
        }
      };
      return pc;
    },
  };
  const A = keep(await rtcNode(relay, flooding, { identity: small }));
  const B = keep(await rtcNode(relay, world, {
    identity: big,
    onHostAnswer: (name, answer, payload) => {
      if (name !== "link/open" || !Buffer.from(payload).toString().startsWith("rtc:answer")) return answer;
      return new Promise((r) => setTimeout(() => r(answer), 300));
    },
  }));
  await relayLink(A, B);
  await until(() => B.made.length === 1 && B.made[0].closed, 4000, "B to drop the flooded negotiation");
  assert(B.made[0].candidates.length === 0, "no queued candidate reaches the dropped peer connection");
  assert((await routes(B)).get(A.peerId) === false, "B stays on the relayed link");
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(5));
  assert(resp[0] === 5, "requests keep crossing the relay");
});

await test("negotiations are capped, and one that never connects is dropped on its deadline", async (keep) => {
  const relay = new FakeRelay();
  // A world where nothing ever connects: descriptions are set and never paired.
  const world = new FakeWebRtc();
  world.maybeConnect = () => {};
  const [small, ...rest] = sortedIdentities(3);
  const A = keep(await rtcNode(relay, world, { identity: small, transportConfig: { maxRtcNegotiating: 1, rtcConnectTimeoutMs: 150 } }));
  const others = [];
  for (const identity of rest) others.push(keep(await rtcNode(relay, world, { identity })));
  for (const n of others) await relayLink(A, n);
  await until(async () => (await linkedPeers(A)).length === 2, 4000, "A's relayed links");
  await settle(50);
  assert(A.made.length === 1, `the cap bounds the peer connections A opens, got ${A.made.length}`);
  await until(() => A.made.every((pc) => pc.closed), 2000, "the stalled negotiation to be dropped");
  assert((await linkedPeers(A)).length === 2, "the relayed links outlive it");
});

summary("WebRTC");
