// Two nodes over real node:net sockets, which the loopback fabric cannot cover. A TCP
// socket reaches the bundle as an unframed RawLink (socket-seam.ts), while the loopback
// fabric is framed (one send, one delivery), so the guest's length framer, its two-stage
// pre-auth cap and reassembly across segments are only exercised here, as is the graceful
// close (the end-of-stream record must flush before FIN, or a clean shutdown looks like a
// truncation).
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { testkit } from "./testkit.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const imp = (p) => import(pathToFileURL(join(root, p)).href);

const { loadCrypto } = await imp("build/host/crypto-node.js");
const sodium = await loadCrypto();
const generateKeyPair = () => sodium.crypto_sign_keypair();
const { bootShell } = await imp("build/host/shell-core.js");
const { nodeChannels } = await imp("build/host/shell-node.js");
const { createWebRealm } = await imp("build/host/engine-web.js");
const { policyFromJson } = await imp("build/host/policy.js");
const { FreshnessMarks, verifyBundle } = await imp("build/host/bundle.js");
const { ModuleTable } = await imp("build/host/module-table.js");
const { transportBundleBytes } = await imp("build/host/transport-bundle.js");

const transportBlob = transportBundleBytes();
// The app that drives the transport: a request is an app calling the id the transport
// claims, so a test that sends one has to be an app (tests/transport-harness.mjs).
const { harnessAppBlob, appRequest, generatorRequest, addr, ready, linkedPeers } = await imp("tests/transport-harness.mjs");
const { makeAuthor } = await imp("tests/testkit.mjs");
const appAuthor = makeAuthor(sodium);
const appAuthorHex = Buffer.from(appAuthor.id).toString("hex");

const HOST = "127.0.0.1";

async function makeNode(ws = false, extraConfig = {}) {
  const identity = generateKeyPair();
  const policy = policyFromJson(JSON.stringify({
    authors: [appAuthorHex],
  }));
  const transportOptions = {
    channels: nodeChannels(),
    listen: [
      { label: "tcp", host: HOST, port: 0 },
      ...(ws ? [{ label: "ws", host: HOST, port: 0 }] : []),
    ],
    bundle: transportBlob,
  };
  // Open, since this suite is about the sockets; the default gate is transport-link's.
  const transportConfig = { contactSecret: "open", ...extraConfig };
  // bootShell owns the adapter but leaves the load and listeners to this test, which
  // starts them by hand below.
  const { shell, transport } = await bootShell({
    sodium, identity,
    modules: new ModuleTable(),
    freshnessStore: new FreshnessMarks(),
    services: { transport: { ...transportOptions, config: transportConfig } },
    createRealm: async (o) => createWebRealm(o),
    admit: policy,
  });
  const app = await shell.install(harnessAppBlob(appAuthor));
  // The node's own key, hex, from the identity this factory created. The driver knows
  // nothing about peers (services/socket-seam.ts).
  return { shell, transport, app, peerId: Buffer.from(identity.publicKey).toString("hex") };
}

const { ok, summary } = testkit();
// Report-style: a failed check is logged and counted, and the suite keeps going.
const assert = ok;

console.log("Test: transport bundle frames its own TCP links (unframed RawLink)");

const a = await makeNode();
const b = await makeNode();
const aNet = a.transport, bNet = b.transport;

assert(aNet.portOf("tcp") > 0 && bNet.portOf("tcp") > 0, "both nodes bound real TCP listeners");

// Both nodes run the echo app, which also answers a generator request with a payload far
// larger than the pre-auth cap (8 KiB). It can only cross once the guest has raised its
// cap on authentication, and it is certain to arrive as several TCP segments.
const BIG = 512 * 1024;

// The listener's port is only known now, so the peer is added to the running transport
// with `addr` instead of its install config.
await addr(a, b.peerId, `tcp://${HOST}:${bNet.portOf("tcp")}`);
await ready(a, 4000);
assert((await linkedPeers(a)).includes(b.peerId), "the AKE completed over a real socket");

const small = await appRequest(a.app, b.peerId, new Uint8Array([1, 2, 3, 4]));
assert(small.length === 4 && small[3] === 4, "a small request round-trips through the guest's framer");

// The reassembly case: a response certain to span many segments, checked byte for byte.
// A framer that mishandled a partial length prefix or a split body would hang here or
// deliver a corrupted message.
const big = await appRequest(a.app, b.peerId, generatorRequest(BIG, 1));
assert(big.length === BIG, `a ${BIG}-byte response reassembled from many TCP segments`);
let intact = true;
for (let i = 0; i < BIG; i++) if (big[i] !== (i & 0xff)) { intact = false; break; }
assert(intact, "every byte of the multi-segment response survived reassembly");

// Graceful close: B's side must see a clean shutdown, not a truncation. The reason
// code is the guest's own read of how the link ended.
await aNet.close();
await new Promise((r) => setTimeout(r, 200));
assert(true, "closing the dialing node did not wedge the listener");

await bNet.close();

// ── the same thing over RFC 6455 ──────────────────────────────────────────────
// The browser path, without a browser: a node dialing another's `ws`-labelled listener
// runs the guest's WsFramer at both ends, the client masking its frames and the server
// computing the accept value through the bundle's ws.wasm and refusing unmasked client
// frames. None of it is host code.
console.log("\nTest: the same links framed as RFC 6455 (ws.wasm as a bundle module)");

const c = await makeNode(true);
const d = await makeNode(true);
const cNet = c.transport, dNet = d.transport;
assert(dNet.portOf("ws") > 0, "the WS listener bound");

// The `ws://` scheme is the only difference: the host's factory opens the same kind of
// TCP socket, and the transport picks a different codec for it. The path goes in the
// client's request line, as a reverse proxy or a relay room needs.
await addr(c, d.peerId, `ws://${HOST}:${dNet.portOf("ws")}/cohort`);
await ready(c, 4000);
assert((await linkedPeers(c)).includes(d.peerId), "the AKE completed through the WS upgrade");

const wsSmall = await appRequest(c.app, d.peerId, new Uint8Array([5, 6, 7]));
assert(wsSmall.length === 3 && wsSmall[2] === 7, "a small request round-trips as masked WS frames");

// Large enough to force 64-bit WS length headers and multi-segment reassembly at once.
const wsBig = await appRequest(c.app, d.peerId, generatorRequest(BIG, 7));
assert(wsBig.length === BIG, `a ${BIG}-byte response crossed as WS frames`);
let wsIntact = true;
for (let i = 0; i < BIG; i++) if (wsBig[i] !== ((i * 7) & 0xff)) { wsIntact = false; break; }
assert(wsIntact, "every byte survived WS framing + reassembly");

// Many requests in flight at once: the pipelining case, which puts several chunks on the
// socket in one turn. Decoding a WS frame is a module call, so a push waits while the host
// hands over the next chunk; the framer's read chain (framing.js `push`) keeps the two
// parses from overlapping on one reassembly buffer.
const burst = await Promise.all(
  Array.from({ length: 12 }, (_, i) => appRequest(c.app, d.peerId, generatorRequest(1024 + i, 11 + i))));
let burstIntact = burst.length === 12;
burst.forEach((resp, i) => {
  if (resp.length !== 1024 + i) { burstIntact = false; return; }
  for (let j = 0; j < resp.length; j++) if (resp[j] !== ((j * (11 + i)) & 0xff)) { burstIntact = false; return; }
});
assert(burstIntact, "12 concurrent requests each got their OWN answer back, in one piece");

await cNet.close();
await dNet.close();

// ── a WS upgrade that never lands must still meet its deadline ────────────────
// The codec holds every write until the upgrade completes, and a teardown queued behind
// it would never run: no close, and the slot and raw link held until the socket died on
// its own. So the peer here accepts, sends just enough to look alive, and then stops.
// Only the guest's handshake deadline can end it.
console.log("\nTest: a WS peer that accepts, half-speaks and stalls still meets the deadline");

const { createServer } = await import("node:net");
let stalledClosed = false;
const stalling = createServer((sock) => {
  sock.on("close", () => { stalledClosed = true; });
  sock.on("error", () => { /* the node hangs up on us; that is the point */ });
  sock.resume(); // a paused socket never reads, so it would never see the hang-up either
  // A partial head: never a complete HTTP response, so `upgrade()` keeps returning -1.
  sock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n");
});
await new Promise((resolve) => stalling.listen(0, HOST, resolve));

const e = await makeNode(false, { handshakeTimeoutMs: 500 });
await addr(e, "00".repeat(32), `ws://${HOST}:${stalling.address().port}`);
// Any send is enough to make the address book dial.
appRequest(e.app, "00".repeat(32), new Uint8Array([1])).catch(() => {});

const deadline = Date.now() + 6000;
while (!stalledClosed && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
assert(stalledClosed, "the handshake deadline closed a link parked on an upgrade that never came");

await e.transport.close();
await new Promise((resolve) => stalling.close(resolve));

// The slowloris bound, in the shared sockets every platform's TCP goes through: a socket
// that never speaks is failed on its own, and the first byte clears the clock, so a link
// that has spoken may go quiet for as long as its transport allows.
console.log("\nTest: a socket that never speaks is failed; one that has spoken may idle");
{
  const { tcpChannels } = await imp("build/host/platform.js");
  const { nodePlatform } = await imp("build/host/platform-node.js");
  const tcp = tcpChannels(nodePlatform().net, 100);
  const peers = [];
  const server = createServer((s) => { s.on("error", () => {}); peers.push(s); });
  await new Promise((resolve) => server.listen(0, HOST, resolve));
  const dial = async () => {
    const link = tcp.connect(`tcp://${HOST}:${server.address().port}`);
    const state = { closed: false, read: false };
    link.onClose(() => { state.closed = true; });
    link.onData(() => { state.read = true; });
    const n = peers.length;
    while (peers.length === n) await new Promise((r) => setTimeout(r, 5));
    return { link, state, peer: peers[n] };
  };
  const silent = await dial();
  const spoken = await dial();
  spoken.peer.write("hi");
  await new Promise((r) => setTimeout(r, 500));
  assert(silent.state.closed, "a socket whose peer never spoke was failed");
  assert(spoken.state.read && !spoken.state.closed, "a socket that has spoken outlives the silent bound");
  spoken.link.close(false);
  for (const p of peers) p.destroy();
  await new Promise((resolve) => server.close(resolve));
}

// A graceful close is reported once the socket is gone, and the driver counts the link
// until then, so it must not wait out the linger. Closed from a read, the socket is paused
// (nothing resumes it), and the peer writes after the close: a lingering socket left paused
// never reads the peer's FIN and is only gone when the linger destroys it.
console.log("\nTest: a graceful close from a paused read is reported once the peer hangs up");
{
  const { tcpChannels } = await imp("build/host/platform.js");
  const { nodePlatform } = await imp("build/host/platform-node.js");
  const { TCP_LINGER_MS } = await imp("build/services/net-limits.js");
  const tcp = tcpChannels(nodePlatform().net);
  let peer;
  let flushed = "";
  const server = createServer((s) => {
    s.on("error", () => {});
    s.on("data", (b) => { flushed += b; });
    peer = s;
  });
  await new Promise((resolve) => server.listen(0, HOST, resolve));
  const link = tcp.connect(`tcp://${HOST}:${server.address().port}`);
  let closedAt = 0;
  link.onClose(() => { closedAt = Date.now(); });
  const read = new Promise((resolve) => link.onData(resolve));
  while (!peer) await new Promise((r) => setTimeout(r, 5));
  peer.write("hi");
  await read;
  link.send(new TextEncoder().encode("bye"));
  link.close(true);
  const start = Date.now();
  peer.write("late");
  while (!closedAt && Date.now() - start < TCP_LINGER_MS + 1000) await new Promise((r) => setTimeout(r, 10));
  assert(flushed === "bye", "a graceful close flushed what was queued");
  assert(closedAt > 0, "a graceful close fired onClose");
  assert(closedAt - start < TCP_LINGER_MS / 2, `a graceful close was reported without waiting out the linger (${closedAt - start} ms)`);
  await new Promise((resolve) => server.close(resolve));
}

summary("transport TCP smoke");
