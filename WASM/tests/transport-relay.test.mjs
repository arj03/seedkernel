// Relays (§12.7): a node holds one channel link to its relay, which is its registration,
// and reaches any registered key through a splice the relay joins end to end, the channel handshake running
// straight through it. The move to WebRTC, and the splice's retirement, are
// net-rtc.test.mjs's. The relay is the in-process fake in fake-relay.mjs, which speaks
// seedrelay's wire. Run after `npm run build`.

import { testkit } from "./testkit.mjs";
import {
  makeTransportHost, until, linkedPeers, transportOp, OpArgs, PROTO, generateKeyPair, LoopbackChannels,
} from "./transport-harness.mjs";
import { FakeRelay, relayUrl } from "./fake-relay.mjs";
import { randomBytes } from "node:crypto";

const { test, assert, summary } = testkit();
const settle = (ms = 50) => new Promise((r) => setTimeout(r, ms));
const RELAY = relayUrl("relay:1"), OTHER = relayUrl("other:1");

const relayState = async (node) => (await transportOp(node, new OpArgs("relayState")))[0];
const joinRelay = (node, url = RELAY) => transportOp(node, new OpArgs("relay").text(url));
const addr = (node, peer, dest, secret = new Uint8Array(32)) =>
  transportOp(node, new OpArgs("addr").blob(Buffer.from(peer, "hex")).blob(secret).text(dest));
const linked = async (a, b) => (await linkedPeers(a)).includes(b.peerId) && (await linkedPeers(b)).includes(a.peerId);
const secrets = (node, list) => transportOp(node, new OpArgs("secrets").blob(Buffer.concat(list)));
const forget = (node, peer) => transportOp(node, new OpArgs("forget").blob(Buffer.from(peer, "hex")));
/** Whether `a`'s request reaches `b`. */
const reaches = async (a, b) => {
  try { await a.request(b.peerId, PROTO, Uint8Array.of(1)); return true; } catch { return false; }
};
// Short deadlines, for tests where a refused caller waits one out.
const FAST = { transportConfig: { handshakeTimeoutMs: 300, unverifiedTimeoutMs: 300 } };

/** A node whose sockets are the relay's. */
function relayNode(relay, opts = {}) {
  return makeTransportHost({ channels: relay.factory(), ...opts });
}

/** Sockets that reach either of two relays. */
const either = (a, b) => ({
  connect: (dest) => a.connect(dest) ?? b.connect(dest),
  listen: async (addrs) => addrs.map(() => 0),
  close() {},
});

/** Register both on the relay and link `a` to `b` through it, as an app that learned `b`'s
 *  key would. */
async function relayed(a, b) {
  for (const n of [a, b]) await joinRelay(n);
  await addr(a, b.peerId, "relay+" + RELAY);
  await a.request(b.peerId, PROTO, Uint8Array.of(0));
}

console.log("\nRelays: registration, splices and the move to a direct link (§12.7)\n");

await test("a node reaches a key through a relay, the handshake running through the splice", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const secret = new Uint8Array(32).fill(7);
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay, { contactSecret: secret }));
  assert(await relayState(B) === 0, "no relay before one is joined");
  await joinRelay(B, RELAY + "/");
  assert(await relayState(B) === 1, "registered by the time `relay` answers");
  await addr(A, B.peerId, "relay+" + RELAY, secret);
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(1, 2, 3));
  assert(resp.length === 3 && resp[2] === 3, "a request crosses the splice");
  assert(relay.splices.length === 1, `one splice, got ${relay.splices.length}`);
  assert(relay.spliceBytes > 1233, "the handshake went through the relay");
  assert(await linked(A, B), "both ends hold the link");
});

await test("nothing on a relay link names a key: registration, calls and tells travel in records", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  await relayed(A, B);
  await transportOp(A, new OpArgs("tell").blob(Buffer.from(B.peerId, "hex")));
  relay.tell(A.peerId, Buffer.from(B.peerId, "hex"));
  await until(() => relay.tells.length === 1, 2000, "the tell to arrive");
  const wire = Buffer.concat(relay.controlWire);
  assert(wire.length > 2 * 1233, "both nodes' handshakes and records crossed the relay links");
  for (const key of [A.peerId, B.peerId, relay.key]) {
    assert(!wire.includes(Buffer.from(key, "hex")), `the key ${key.slice(0, 8)} is not on the wire`);
  }
});

await test("a relay URL names a relay by its key and nothing more", async (keep) => {
  const A = keep(await relayNode(new FakeRelay("relay:1")));
  for (const [url, why] of [[RELAY + "/room", "a path"], ["ws://relay:1", "no key"], ["ws://ab@relay:1", "a short key"]]) {
    let msg = "";
    try { await joinRelay(A, url); } catch (e) { msg = String(e.message); }
    assert(msg.includes("<key>"), `${why} is refused, got "${msg}"`);
  }
});

await test("a relay that cannot prove the key its URL names does not register the node", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const B = keep(await relayNode(relay));
  // relay:1 dialed under another relay's key, as a relay posing as it would be.
  await joinRelay(B, relayUrl("elsewhere:1").replace("@elsewhere:1", "@relay:1"));
  await settle(200);
  assert(await relayState(B) === 2, "a relay whose signature does not verify under the pinned key is not taken");
  assert(relay.registered.size === 0, "and the node never named itself to it");
});

await test("a private relay registers only a node given its secret, in the URL or beside it", async (keep) => {
  const secret = randomBytes(32);
  const relay = new FakeRelay("relay:1", { secret });
  const none = keep(await relayNode(relay, FAST));
  await joinRelay(none);
  const wrong = keep(await relayNode(relay, FAST));
  await joinRelay(wrong, relay.url(randomBytes(32)));
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  await joinRelay(A, relay.url(secret));
  await transportOp(B, new OpArgs("relay").text(RELAY).text(secret.toString("hex")));
  assert(await relayState(none) === 2 && await relayState(wrong) === 2, "no secret, or another, is not registered");
  assert(await relayState(A) === 1 && await relayState(B) === 1, "the secret registers, either way it is given");
  // The splice needs no proof of its own; A calls B through the private relay.
  await addr(A, B.peerId, "relay+" + relay.url(secret));
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(4));
  assert(resp[0] === 4, "a request crosses the private relay");
});

await test("a peer's address through a private home relay need not carry its secret", async (keep) => {
  const secret = randomBytes(32);
  const relay = new FakeRelay("relay:1", { secret });
  const A = keep(await relayNode(relay)), B = keep(await relayNode(relay));
  for (const n of [A, B]) await joinRelay(n, relay.url(secret));
  await addr(A, B.peerId, "relay+" + RELAY);
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(6));
  assert(resp[0] === 6, "A calls B on the link it registered with");
  assert(await relayState(A) === 1 && relay.controls.size === 2, "and keeps that one link, secret and all");
});

await test("a tell goes to the home relay and comes back through the status, unread", async (keep) => {
  const home = new FakeRelay("relay:1"), other = new FakeRelay("other:1");
  const told = [];
  const A = keep(await makeTransportHost({
    channels: either(home, other),
    onStatus: (status) => { if (status[0] === 1) told.push(Buffer.from(status.subarray(1)).toString()); },
  }));
  const B = keep(await relayNode(other));
  assert((await transportOp(A, new OpArgs("tell").blob(Buffer.from("early"))))[0] === 0, "no home relay takes a tell yet");
  await joinRelay(A);
  await joinRelay(B, OTHER);
  home.onTell = (key, bytes) => home.tell(key, Buffer.concat([Buffer.from("re: "), bytes]));
  assert((await transportOp(A, new OpArgs("tell").blob(Buffer.from("join lobby"))))[0] === 1, "the home relay takes one");
  await until(() => told.length === 1, 2000, "the relay's answer to reach the host");
  assert(told[0] === "re: join lobby" && home.tells.length === 1, `the host hears what the relay says, got ${told}`);
  // A relay the node only calls through is not heard.
  await addr(A, B.peerId, "relay+" + OTHER);
  await A.request(B.peerId, PROTO, Uint8Array.of(1));
  other.tell(A.peerId, Buffer.from("stray"));
  await settle(100);
  assert(told.length === 1, "a relay A only calls through is not passed on");
});

await test("a relay a peer is called through gets no secret of the home relay's", async (keep) => {
  const secret = randomBytes(32);
  const home = new FakeRelay("relay:1", { secret });
  const other = new FakeRelay("other:1");
  const A = keep(await makeTransportHost({ channels: either(home, other) }));
  const B = keep(await relayNode(other));
  await joinRelay(A, home.url(secret));
  await joinRelay(B, OTHER);
  await addr(A, B.peerId, "relay+" + OTHER);
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(5));
  assert(resp[0] === 5, "A calls B through the other relay");
  assert(other.registered.has(A.peerId), "the other relay, open, registered A without the home relay's secret");
});

await test("a relay a peer was only called through is left once it idles, and the home relay kept", async (keep) => {
  const home = new FakeRelay("relay:1"), other = new FakeRelay("other:1");
  const A = keep(await makeTransportHost({ channels: either(home, other), transportConfig: { linkIdleTimeoutMs: 200 } }));
  const B = keep(await relayNode(other));
  await joinRelay(A);
  await joinRelay(B, OTHER);
  await addr(A, B.peerId, "relay+" + OTHER);
  await A.request(B.peerId, PROTO, Uint8Array.of(1));
  assert(other.registered.has(A.peerId), "a call registers the caller on the relay it goes through");
  await until(() => !other.registered.has(A.peerId), 3000, "the idle relay to be left");
  assert(await relayState(A) === 1 && home.registered.has(A.peerId), "the home relay is kept");
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(2));
  assert(resp[0] === 2, "the next call goes through it again");
});

await test("a relay reached at two origins is one link, so its calls still reach the node", async (keep) => {
  const relay = new FakeRelay("relay:1", { aliases: ["alias:1"] });
  const A = keep(await relayNode(relay)), B = keep(await relayNode(relay)), C = keep(await relayNode(relay));
  for (const n of [A, B, C]) await joinRelay(n);
  // B's address spells the relay another way, as one for a console node behind port 80 may.
  await addr(A, B.peerId, "relay+" + relay.url(null, "alias:1"));
  assert((await A.request(B.peerId, PROTO, Uint8Array.of(1)))[0] === 1, "A calls B through it");
  assert(relay.controls.size === 3, `on the link A registered with, got ${relay.controls.size} relay links`);
  await addr(C, A.peerId, "relay+" + RELAY);
  assert((await C.request(A.peerId, PROTO, Uint8Array.of(2)))[0] === 2, "and A still takes calls on it");
});

await test("a relay socket whose close the host refuses is closed on a later wake, however often refused", async (keep) => {
  const relay = new FakeRelay("relay:1");
  let refusals = 2;
  const A = keep(await relayNode(relay, {
    onHostCall: (name) => {
      if (name === "link/close" && refusals > 0) { refusals--; throw new Error("guest: budget refused the close"); }
    },
  }));
  await joinRelay(A);
  assert(relay.registered.has(A.peerId), "registered");
  await joinRelay(A, "");
  await until(() => !relay.registered.has(A.peerId), 2000, "the goodbye to leave the relay");
  await until(() => refusals === 0, 2000, "the owed close, refused once more, then asked again");
});

await test("a key the relay does not know fails the request at once", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  await addr(A, "ab".repeat(32), "relay+" + RELAY);
  const t0 = Date.now();
  let failed = false;
  try { await A.request("ab".repeat(32), PROTO, Uint8Array.of(1)); } catch { failed = true; }
  assert(failed, "the request fails");
  assert(Date.now() - t0 < 1000, `it fails at once, took ${Date.now() - t0} ms`);
  assert(relay.calls === 1, "the relay was asked");
});

await test("dial answers once the peer is linked, and at once for one nobody can reach", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  for (const n of [A, B]) await joinRelay(n);
  const dial = (peer) => transportOp(A, new OpArgs("dial").blob(Buffer.from(peer, "hex")).u32(5000));
  await addr(A, B.peerId, "relay+" + RELAY);
  assert((await dial(B.peerId))[0] === 1, "a dial to a registered peer answers linked");
  assert(await linked(A, B), "and the link is up at both ends");
  assert((await dial(B.peerId))[0] === 1, "a peer already linked answers at once");
  await addr(A, "ab".repeat(32), "relay+" + RELAY);
  const t0 = Date.now();
  assert((await dial("ab".repeat(32)))[0] === 0, "a key the relay does not know answers not linked");
  assert(Date.now() - t0 < 1000, `without waiting out the timeout, took ${Date.now() - t0} ms`);
  assert((await dial("cd".repeat(32)))[0] === 0, "and so does a key never taught");
});

await test("ice names the STUN the transport asks: the relay a peer is linked through", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  await relayed(A, B);
  const ice = JSON.parse(new TextDecoder().decode(await transportOp(A, new OpArgs("ice").blob(Buffer.from(B.peerId, "hex")))));
  const urls = ice.map((s) => s.urls);
  assert(urls.includes("stun:relay:3478") && urls.includes("stun:relay:3479"), `the relay's STUN on both ports, got ${JSON.stringify(urls)}`);
});

await test("a peer taught without a secret is dialed with none, not this node's own", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const secret = new Uint8Array(32).fill(3);
  // Both hold the same secret, so presenting A's own would open B.
  const A = keep(await relayNode(relay, { contactSecret: secret, ...FAST }));
  const B = keep(await relayNode(relay, { contactSecret: secret, ...FAST }));
  for (const n of [A, B]) await joinRelay(n);
  await addr(A, B.peerId, "relay+" + RELAY, new Uint8Array(0));
  assert(!(await reaches(A, B)), "an empty secret presents none");
  await addr(A, B.peerId, "relay+" + RELAY, secret);
  assert(await reaches(A, B), "and the peer's own secret opens it");
});

await test("a relayed accept waits for a caller slow to reach the relay, past a stranger's bound", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay, { transportConfig: { unverifiedTimeoutMs: 200 } }));
  for (const n of [A, B]) await joinRelay(n);
  await addr(A, B.peerId, "relay+" + RELAY);
  relay.paused = true; // A's first message is still on its way when B's end is up
  const answer = reaches(A, B);
  await until(() => relay.pausedBytes > 0, 3000, "the call to reach the relay");
  await settle(500);
  relay.resume();
  assert(await answer, "the call goes through once its first message arrives");
});

await test("the callee's contact secret still gates a relayed dial", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay, { transportConfig: { handshakeTimeoutMs: 300 } }));
  const B = keep(await relayNode(relay, { contactSecret: new Uint8Array(32).fill(1), transportConfig: { unverifiedTimeoutMs: 300 } }));
  await joinRelay(B);
  await until(async () => (await relayState(B)) === 1, 2000, "B registered");
  await addr(A, B.peerId, "relay+" + RELAY, new Uint8Array(32).fill(2));
  let failed = false;
  try { await A.request(B.peerId, PROTO, Uint8Array.of(1)); } catch { failed = true; }
  assert(failed, "a caller without the secret gets nothing through the splice");
  assert(!(await linkedPeers(B)).includes(A.peerId));
});

await test("a caller holding one of the node's other secrets is answered, and nobody else is", async (keep) => {
  // A room's secret, which both A and B know, beside B's own contact secret.
  const relay = new FakeRelay("relay:1");
  const secret = new Uint8Array(32).fill(1), room = new Uint8Array(32).fill(3);
  const A = keep(await relayNode(relay, FAST));
  const C = keep(await relayNode(relay, FAST));
  const B = keep(await relayNode(relay, { contactSecret: secret, ...FAST }));
  for (const n of [A, B, C]) await joinRelay(n);
  await secrets(B, [room]);
  await addr(A, B.peerId, "relay+" + RELAY, room);
  await addr(C, B.peerId, "relay+" + RELAY);
  assert(await reaches(A, B), "the room's secret opens B's accept");
  assert(!(await reaches(C, B)) && !(await linkedPeers(B)).includes(C.peerId), "a caller with neither draws nothing");
  await addr(C, B.peerId, "relay+" + RELAY, secret);
  assert(await reaches(C, B), "and the contact secret still opens it");
});

await test("what the relay names a caller decides nothing", async (keep) => {
  // A relay that names every caller as A, who shares a room with B. C, holding no secret,
  // gets nothing in A's name; C holding the room's secret links as itself.
  const relay = new FakeRelay("relay:1");
  const room = new Uint8Array(32).fill(3);
  const A = keep(await relayNode(relay, FAST));
  const C = keep(await relayNode(relay, FAST));
  const B = keep(await relayNode(relay, { contactSecret: new Uint8Array(32).fill(1), ...FAST }));
  for (const n of [A, B, C]) await joinRelay(n);
  await secrets(B, [room]);
  relay.callerName = A.peerId;
  await addr(C, B.peerId, "relay+" + RELAY);
  assert(!(await reaches(C, B)), "the caller behind A's name gets nothing through");
  assert((await linkedPeers(B)).length === 0, "and B holds no link to anyone");
  await addr(C, B.peerId, "relay+" + RELAY, room);
  assert(await reaches(C, B), "with the room's secret it links");
  assert((await linkedPeers(B)).includes(C.peerId) && !(await linkedPeers(B)).includes(A.peerId),
    "as the key it proved, not the one the relay named");
});

await test("secrets names the whole list, and forget drops a peer's links and its address", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const room = new Uint8Array(32).fill(3);
  const A = keep(await relayNode(relay, FAST));
  const B = keep(await relayNode(relay, { contactSecret: new Uint8Array(32).fill(1), ...FAST }));
  for (const n of [A, B]) await joinRelay(n);
  await secrets(B, [room]);
  await addr(A, B.peerId, "relay+" + RELAY, room);
  assert(await reaches(A, B) && await linked(A, B), "linked under the room's secret");
  // B hangs up on A: the link goes at both ends, with a goodbye.
  await forget(B, A.peerId);
  await until(async () => !(await linkedPeers(A)).includes(B.peerId) && !(await linkedPeers(B)).includes(A.peerId),
    2000, "the link to close at both ends");
  // A still has B's address and calls again, but B has left the room.
  await secrets(B, []);
  assert(!(await reaches(A, B)), "a secret left out of the next list opens nothing");
  // And a forgotten address is no address: the request fails without a call.
  const calls = relay.calls;
  await forget(A, B.peerId);
  assert(!(await reaches(A, B)) && relay.calls === calls, "a forgotten peer is not dialed");
  let msg = "";
  try { await transportOp(A, new OpArgs("secrets").blob(Uint8Array.of(1, 2, 3))); } catch (e) { msg = String(e.message ?? e); }
  assert(msg.includes("32-byte"), `a malformed list is refused, got "${msg}"`);
});

await test("a peer address naming the wrong key for the home relay fails its dial and leaves the relay link up", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay, FAST));
  const B = keep(await relayNode(relay, FAST));
  for (const n of [A, B]) await joinRelay(n);
  const links = relay.controls.size;
  // relay:1's address, under another relay's key.
  const wrong = OTHER.replace("@other:1", "@relay:1");
  await addr(A, B.peerId, "relay+" + wrong);
  assert(!(await reaches(A, B)), "the dial through a relay pinned to another key fails");
  assert(await relayState(A) === 1 && relay.controls.size === links, "A stays registered on its home relay, on the same link");
  await addr(A, B.peerId, "relay+" + RELAY);
  assert(await reaches(A, B), "and the right address still reaches B");
});

await test("a peer forgotten while its dial is in flight is not linked", async (keep) => {
  const relay = new FakeRelay("relay:1");
  // A's splice socket opens late, so the forget lands while the dial still waits on it.
  let dialing = false, open;
  const opened = new Promise((r) => { open = r; });
  const lateSplice = (name, answer, payload) => {
    if (name !== "link/open" || !Buffer.from(payload).includes("splice=")) return answer;
    dialing = true;
    return opened.then(() => answer);
  };
  const A = keep(await relayNode(relay, { onHostAnswer: lateSplice }));
  const B = keep(await relayNode(relay));
  for (const n of [A, B]) await joinRelay(n);
  await addr(A, B.peerId, "relay+" + RELAY);
  const sent = reaches(A, B);
  await until(() => dialing, 2000, "A's dial to reach its splice");
  await forget(A, B.peerId);
  open();
  assert(!(await sent), "what was waiting on the dial fails");
  await settle(200);
  assert(!(await linkedPeers(A)).includes(B.peerId) && !(await linkedPeers(B)).includes(A.peerId),
    "and no link comes up behind the forget");
});

await test("a caller outside the callee's admitPeers is closed at msg3, as on any accept", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay, { transportConfig: { handshakeTimeoutMs: 300 } }));
  const B = keep(await relayNode(relay, { admitPeers: [generateKeyPair().publicKey] }));
  await joinRelay(B);
  await addr(A, B.peerId, "relay+" + RELAY);
  let failed = false;
  try { await A.request(B.peerId, PROTO, Uint8Array.of(1)); } catch { failed = true; }
  assert(failed, "the request fails");
  assert(relay.calls === 1 && relay.splices.length === 1, "the callee opened its end, whatever the relay named");
  assert(!(await linkedPeers(B)).includes(A.peerId), "and did not link the caller");
});

await test("a call on a relay the node only calls through is not taken", async (keep) => {
  const home = new FakeRelay("relay:1"), other = new FakeRelay("other:1");
  const A = keep(await makeTransportHost({ channels: either(home, other) }));
  const B = keep(await relayNode(other, { transportConfig: { handshakeTimeoutMs: 300 } }));
  await joinRelay(A);
  await joinRelay(B, OTHER);
  await addr(A, B.peerId, "relay+" + OTHER);
  await A.request(B.peerId, PROTO, Uint8Array.of(1));
  await forget(B, A.peerId);
  await addr(B, A.peerId, "relay+" + OTHER);
  assert(other.registered.has(A.peerId), "A is still registered where it called through");
  let failed = false;
  try { await B.request(A.peerId, PROTO, Uint8Array.of(2)); } catch { failed = true; }
  assert(failed && other.calls === 2 && other.splices.length === 1, "B's call there reaches A and is not taken");
});

await test("a relay that never confirms a registration is given up at the handshake's deadline", async (keep) => {
  // Until then every dial of the peer waits on the relay, one to an address that works too.
  const relay = new FakeRelay("relay:1"), fabric = new LoopbackChannels();
  relay.silent = true;
  const B = keep(await makeTransportHost({ channels: fabric.view(), listen: [{ label: "tcp", host: "loopback", port: 0 }] }));
  const A = keep(await makeTransportHost({ channels: either(relay, fabric.view()), ...FAST }));
  await addr(A, B.peerId, "relay+" + RELAY);
  assert(!(await reaches(A, B)), "the relay reaches nobody");
  await addr(A, B.peerId, `tcp://loopback:${B.driver.portOf("tcp")}`);
  assert(await reaches(A, B), "and the peer's next address is dialed");
  await joinRelay(A);
  assert((await relayState(A)) === 2, "as a home relay it is redialed");
});

await test("a restarted relay is redialed, and the next send links again", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  await relayed(A, B);
  relay.restart();
  await until(async () => (await relayState(A)) === 2, 2000, "the dropped relay to read as redialing");
  await until(async () => (await relayState(A)) === 1 && (await relayState(B)) === 1, 5000, "the relay to be redialed");
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(1));
  assert(resp[0] === 1, "a request dials through the relay again");
  assert(relay.splices.length === 2, `a second splice, got ${relay.splices.length}`);
});

await test("the host is told its status when the relay's state changes", async (keep) => {
  const relay = new FakeRelay("relay:1");
  // A status may be told again unchanged.
  const told = [];
  const states = () => told.filter((s, i) => s !== told[i - 1]).join();
  const A = keep(await relayNode(relay, { onStatus: (status) => { if (status[0] === 0) told.push(status[1]); } }));
  await joinRelay(A);
  assert(states() === "2,1", `joining tells it is on its way, then registered, got ${told}`);
  relay.restart();
  await until(() => states() === "2,1,2,1", 5000, "the drop and the redial to be told");
  await joinRelay(A, "");
  await until(() => states() === "2,1,2,1,0", 2000, "leaving to be told");
});

await test("a call the relay cannot join fails that send, and the next one goes through", async (keep) => {
  const relay = new FakeRelay("relay:1");
  relay.refuseSplices = true;
  const A = keep(await relayNode(relay, { transportConfig: { handshakeTimeoutMs: 300 } }));
  const B = keep(await relayNode(relay));
  for (const n of [A, B]) await joinRelay(n);
  await addr(A, B.peerId, "relay+" + RELAY);
  let failed = false;
  try { await A.request(B.peerId, PROTO, Uint8Array.of(1)); } catch { failed = true; }
  assert(failed, "no splice, no link");
  relay.refuseSplices = false;
  const resp = await A.request(B.peerId, PROTO, Uint8Array.of(2));
  assert(resp[0] === 2);
});

await test("what was sent to a peer before it is forgotten reaches it, ahead of the goodbye", async (keep) => {
  const relay = new FakeRelay("relay:1");
  let reason = "";
  // A seals slowly, as a busy link does: a record waits its turn behind the ones before
  // it, so most of these are still queued when the close comes.
  const slowSeal = (name, answer) => (name.endsWith("/seal") ? new Promise((r) => setTimeout(() => r(answer), 20)) : answer);
  const A = keep(await relayNode(relay, { onHostAnswer: slowSeal }));
  const B = keep(await relayNode(relay, { onLinkClosed: (_id, r) => { reason = r; } }));
  await relayed(A, B);
  const before = (await B.seen()).length;
  const sends = [];
  for (let i = 0; i < 10; i++) sends.push(A.sendNoReply(B.peerId, PROTO, Uint8Array.of(9, i)));
  await Promise.all(sends);
  await forget(A, B.peerId);
  await until(() => reason !== "", 3000, "B's link to close");
  const got = (await B.seen()).length - before;
  assert(got === 10, `all 10 records arrive, got ${got}`);
  assert(reason === "clean", `and the goodbye behind them, got "${reason}"`);
});

await test("the host is told its status when who is linked changes, ahead of a new peer's first frame", async (keep) => {
  const relay = new FakeRelay("relay:1");
  // What B's host hears, in order: who is linked (`onStatus`), each as its key in hex and
  // then "d" for a direct link or "r" for a relayed one, and each frame delivered.
  const heard = [];
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay, {
    // `[0][relay u8]`, then `[key 32][direct u8]` per linked peer.
    onStatus: (status) => {
      if (status[0] !== 0) return;
      const linked = [];
      for (let off = 2; off + 33 <= status.length; off += 33) {
        linked.push(Buffer.from(status.subarray(off, off + 32)).toString("hex") + (status[off + 32] === 1 ? "d" : "r"));
      }
      heard.push(linked.join());
    },
    onHostCall: (name) => { if (name === "link/deliver") heard.push("frame"); },
  }));
  // A's request is what dials, so its frame comes in right behind the handshake.
  await relayed(A, B);
  const linked = heard.indexOf(A.peerId + "r");
  assert(linked >= 0 && linked < heard.indexOf("frame"),
    `B is told A is linked, through the relay, before A's frame is delivered, got ${heard}`);
  await forget(B, A.peerId);
  await until(() => heard.at(-1) === "", 2000, "B to be told nobody is linked");
});

await test("a peer reached only through a relay is handed one frame's worth of requests at a time, the rest held until answers free room", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  await relayed(A, B);
  // A relay forwarding nothing: what A hands it is all it would ever have to drain.
  relay.paused = true;
  // Six of 600 KB, so three fit in one 2 MiB frame's worth and a fourth does not. Sent
  // through the host's door, which does not wait for one answer before the next request;
  // B's app claims no such protocol, so each is answered empty.
  const size = 600_000;
  const answers = [];
  for (let i = 0; i < 6; i++) answers.push(A.requestAsHost(B.peerId, "unclaimed", new Uint8Array(size).fill(i)));
  await until(() => relay.pausedBytes >= 3 * size, 3000, "A to hand the relay three");
  await settle(300);
  assert(relay.pausedBytes < 4 * size, `A hands the relay three and holds the rest, got ${relay.pausedBytes} bytes`);
  relay.resume();
  const got = await Promise.all(answers);
  assert(got.length === 6, "every request is answered once the relay forwards");
});

await test("a request held back from the relay starts its clock when it goes out", async (keep) => {
  // B answers 450 ms after it hears a request. The three A holds back until the first three
  // are answered wait 900 ms in all, past A's 700 ms timeout, but only 450 ms for B.
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay, { transportConfig: { requestTimeoutMs: 700 } }));
  const B = keep(await relayNode(relay, {
    onHostAnswer: (name, answer) => (name === "link/deliver" ? settle(450).then(() => answer) : answer),
  }));
  await relayed(A, B);
  const answers = Array.from({ length: 6 }, (_, i) => A.requestAsHost(B.peerId, PROTO, new Uint8Array(600_000).fill(i))
    .then((r) => r[0], () => "failed"));
  assert((await Promise.all(answers)).join() === "0,1,2,3,4,5", `each gets its answer, got ${await Promise.all(answers)}`);
});

await test("requests held back behind an unanswered one fail with it, unless the peer was heard", async (keep) => {
  // B never answers the first request, which fills the relay's window until A's 700 ms are up.
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay, { transportConfig: { requestTimeoutMs: 700 } }));
  const B = keep(await relayNode(relay, {
    onHostAnswer: (name, answer, payload) => (name === "link/deliver" && payload.length > 1_000_000 ? new Promise(() => {}) : answer),
  }));
  await relayed(A, B);
  const send = () => {
    const t0 = Date.now();
    return Promise.all([1_900_000, 300_000, 300_000].map((n) => A.requestAsHost(B.peerId, PROTO, new Uint8Array(n))
      .then(() => "answered", () => (Date.now() - t0 < 1200 ? "failed" : "failed late"))));
  };
  const talking = send();
  await settle(350);
  await B.requestAsHost(A.peerId, PROTO, Uint8Array.of(1));
  assert((await talking).join() === "failed,answered,answered", `a peer that was heard gets the rest, got ${await talking}`);
  relay.paused = true;
  const silent = await send();
  assert(silent.join() === "failed,failed,failed", `a silent one costs a single timeout, got ${silent}`);
});

await test("requests sent to a peer before its relayed link is up are all answered", async (keep) => {
  const relay = new FakeRelay("relay:1");
  const A = keep(await relayNode(relay));
  const B = keep(await relayNode(relay));
  for (const n of [A, B]) await joinRelay(n);
  await addr(A, B.peerId, "relay+" + RELAY);
  relay.paused = true; // the splice's handshake waits, so the first frame's worth queues on the dial
  const answers = Array.from({ length: 6 }, (_, i) => A.requestAsHost(B.peerId, PROTO, new Uint8Array(600_000).fill(i))
    .then((r) => r[0], () => "failed"));
  await until(() => relay.pausedBytes > 0, 3000, "the dial to reach the relay");
  await settle(200);
  relay.resume();
  assert((await Promise.all(answers)).join() === "0,1,2,3,4,5", `each with its own answer, got ${await Promise.all(answers)}`);
});

summary("Relays");
