// Load behaviour of the half-open budgets (§12.6.2; TRANSPORT, Refusals are silent). The concealed
// handshake refuses strangers silently (an immediate close would be an oracle), so an
// unproven connection holds a socket for the whole deadline, and these budgets protect the
// node. Three questions: what an unproven connection costs, whether a flood from outside
// the contact secret can keep members out, and whether the budgets behave as the constants
// say. Entirely over the in-process fabric, so the numbers cover crypto and allocation cost
// per connection, not kernel socket limits. The limiter lives inside the transport guest,
// so every assertion is on observable behaviour (is a socket evicted or refused, does a
// member still complete its handshake), never a counter.

import {
  makeTransportHost, sodium as realSodium, LoopbackChannels, InjectedChannels, until, transportBlob, verifyBundle,
  ready, linkedPeers, PROTO,
} from "./transport-harness.mjs";
import { testkit } from "./testkit.mjs";

const CONTACT = new Uint8Array(32).fill(3);

/** The node's sodium, wrapped to count the asymmetric operations. The guest reaches ML-KEM
 *  through its private module and the other transforms through the host seam, so this is
 *  the real cost of a connection, including the ephemeral keypair, which is
 *  `crypto/random` plus an x25519/dh against the base point and so counts as a scalarmult. */
function countingSodium(base) {
  const ops = { scalarmult: 0, sign: 0, verify: 0, aead: 0 };
  const charge = {
    crypto_scalarmult: "scalarmult",
    crypto_sign_detached: "sign",
    crypto_sign_verify_detached: "verify",
    aesGcmSeal: "aead",
    aesGcmOpen: "aead",
  };
  const sodium = new Proxy(base, {
    get(t, p, r) {
      const v = Reflect.get(t, p, r);
      if (typeof v !== "function") return v;
      const key = charge[p];
      if (key) return (...a) => { ops[key]++; return v.apply(t, a); };
      return v.bind(t);
    },
  });
  return { sodium, ops, reset() { for (const k of Object.keys(ops)) ops[k] = 0; } };
}

/** A listening node, with its half-open budgets set for the test. */
async function server(fabric, halfOpen, opts = {}) {
  const n = await makeTransportHost({
    channels: fabric.view(), listen: [{ label: "tcp", host: "loopback", port: 0 }],
    contactSecret: CONTACT, transportHalfOpen: halfOpen, ...opts,
  });
  return n;
}

/** A raw dial that opens a socket and then sends nothing: the cheapest possible flood,
 *  which the deadline exists for. `closed` flips when the server evicts or refuses it. */
function silentDial(fabric, port, host) {
  const ch = fabric.connect(`tcp://${host}:${port}`);
  const st = { ch, closed: false };
  ch.onData(() => {});
  ch.onClose(() => { st.closed = true; });
  return st;
}

/** A real member node that dials the server and must complete its handshake. */
async function member(fabric, serverNode, host) {
  const m = await makeTransportHost({ channels: fabric.view(), contactSecret: CONTACT });
  // The server's port is only known once it is listening, so the peer is added to the
  // running transport instead of its install config. `host` is what the fabric reports as
  // `remoteAddr`, which the per-source cap counts by (§12.6.2).
  m.addr(serverNode.peerId, `tcp://${host}:${serverNode.driver.portOf("tcp")}`, CONTACT);
  return m;
}

const { test, assert, keep, note, sleep, summary } = testkit();

console.log("\nTransport load behaviour (§12.6.2)\n");

// ─────────────────────────────────────────────────────────────────────────────
await test("a silent stranger costs NO asymmetric crypto", async () => {
  // Key material waits until a msg1 opens (guest `ensureKeys`). Generating an X25519
  // keypair on accept would give every inbound connection a keygen before the peer proved
  // anything, the cheapest flood there is.
  const N = 200;
  const fabric = new LoopbackChannels();
  const c = countingSodium(realSodium);
  const s = keep(await server(fabric, { unverified: N + 1, perSource: N + 1, verified: N + 1 }, { sodium: c.sodium }));
  c.reset(); // boot (manifest verify, hashing) is not what this measures
  const t0 = process.hrtime.bigint();
  const dials = [];
  for (let i = 0; i < N; i++) dials.push(silentDial(fabric, s.driver.portOf("tcp"), `10.0.${(i >> 8) & 255}.${i & 255}`));
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  await sleep(300); // let every accept reach the guest before reading the bill
  note(`${N} silent connections accepted in ${ms.toFixed(0)}ms (${(ms * 1000 / N).toFixed(1)}µs each)`);
  note(`asymmetric ops charged: scalarmult=${c.ops.scalarmult} sign=${c.ops.sign} verify=${c.ops.verify}`);
  assert(c.ops.scalarmult === 0, `a silent stranger cost ${c.ops.scalarmult} scalarmults (keygen or DH), want 0`);
  assert(c.ops.sign === 0 && c.ops.verify === 0, "a silent stranger must cost no signature work");
  assert(dials.every((d) => !d.closed), "a silent stranger inside budget must be held, not refused");
});

await test("a stranger's tiny WebSocket frames cost nothing past the first", async () => {
  // Every frame that reaches ws.wasm is a call the realm waits on, so ten thousand six-byte
  // pings in one read would hold up every other link while they were unmasked and answered.
  const factory = new InjectedChannels();
  let calls = 0;
  const s = keep(await makeTransportHost({ channels: factory, contactSecret: CONTACT, onHostCall: (name) => { if (name === "ws") calls++; } }));
  for (const [kind, head] of [["ping", 0x89], ["fragment", 0x02]]) {
    let deliver = null;
    const sent = [];
    factory.give({
      stream: true, remoteAddr: "10.9.0.1", send: (b) => sent.push(b), buffered: () => 0, close() {},
      resume() {}, onData: (cb) => { deliver = cb; }, onClose() {},
    }, { listener: "ws" });
    calls = 0;
    deliver(new TextEncoder().encode("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"));
    await until(() => sent.length === 1, 2000, "the upgrade");
    const frames = new Uint8Array(60_000);
    for (let at = 0; at < frames.length; at += 6) frames.set([head, 0x80], at);
    deliver(frames);
    await sleep(100);
    assert(calls === 1 && sent.length === 1, `ten thousand ${kind}s cost ${calls - 1} module calls and ${sent.length - 1} answers past the upgrade, want none`);
  }
  assert((await linkedPeers(s)).length === 0, "and the node still answers its host");
});

await test("a stranger who TRIES costs one AEAD open and nothing more", async () => {
  // A flood that bothers to send plausible bytes should not cost meaningfully more than
  // one that sends none. Verification of msg1 is a hash and a Poly1305 check; everything
  // expensive is behind it.
  const N = 100;
  const fabric = new LoopbackChannels();
  const c = countingSodium(realSodium);
  const s = keep(await server(fabric, { unverified: N + 1, perSource: N + 1, verified: N + 1 }, { sodium: c.sodium }));
  c.reset();
  const dials = [];
  for (let i = 0; i < N; i++) {
    const d = silentDial(fabric, s.driver.portOf("tcp"), `10.1.${(i >> 8) & 255}.${i & 255}`);
    // A plausible msg1: right suite byte and length, wrong everything else. The suite
    // byte matters: with a wrong one the guest refuses on the byte alone, a cheaper path
    // than a real attacker gets.
    const junk = new Uint8Array(1233);
    junk[0] = 0x04; // SUITE_CHANNEL_CONCEALED
    for (let j = 1; j < junk.length; j++) junk[j] = (i * 31 + j) & 255;
    d.ch.send(junk);
    dials.push(d);
  }
  await sleep(400);
  note(`${N} garbage msg1 rejected; scalarmult=${c.ops.scalarmult} aead=${c.ops.aead} ` +
       `(${(c.ops.aead / N).toFixed(2)} AEAD opens per connection)`);
  assert(c.ops.scalarmult === 0, `garbage msg1 cost ${c.ops.scalarmult} scalarmults, want 0`);
  assert(c.ops.sign === 0, "garbage must not reach the signing path");
  assert(c.ops.aead === N, `a plausible rejected msg1 must cost exactly one AEAD open, got ${c.ops.aead / N} each`);
  assert(dials.every((d) => !d.closed), "a refusal is SILENCE, not a close — the deadline does that");
});

await test("an outside flood CANNOT keep members out", async () => {
  // The property the budget design exists for. Separate tiers are not enough on their
  // own: a saturating flood would refuse the member on accept, before it could send the
  // message that promotes it. Eviction fixes that: a new arrival displaces the stalest
  // stranger, proves itself in one round trip, and leaves the contended budget.
  const UNVER = 24;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: UNVER, perSource: UNVER, verified: 8 }));
  const flood = [];
  for (let i = 0; i < UNVER; i++) flood.push(silentDial(fabric, s.driver.portOf("tcp"), `10.2.${i}.1`));
  await sleep(300);
  assert(flood.every((d) => !d.closed), "the unverified budget should be saturated, not shedding");

  const m = keep(await member(fabric, s, "10.9.9.9"));
  await ready(m, 4000);
  const evicted = flood.filter((d) => d.closed).length;
  note(`under a saturating flood: member authenticated = ${(await linkedPeers(m)).length === 1}; ` +
       `${evicted} stranger(s) evicted`);
  assert((await linkedPeers(m)).includes(s.peerId),
    "A MEMBER WAS DENIED SERVICE BY AN OUTSIDE FLOOD — the budgets are not separated");
  assert(evicted >= 1, "a saturated budget must EVICT to make room, not refuse the newcomer");
  assert(flood[0].closed, "eviction must take the OLDEST stranger first");
});

await test("members keep getting in under a SUSTAINED flood", async () => {
  // Not one member against a static flood, but many arriving while the attacker keeps
  // pushing. Every one must complete.
  const UNVER = 16;
  const ROUNDS = 8;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: UNVER, perSource: UNVER, verified: 16 }));
  let n = 0;
  const flood = () => silentDial(fabric, s.driver.portOf("tcp"), `10.5.${(n++) % 250}.1`);
  for (let i = 0; i < UNVER; i++) flood();

  let authed = 0;
  for (let i = 0; i < ROUNDS; i++) {
    for (let j = 0; j < 4; j++) flood(); // attacker keeps pushing
    const m = keep(await member(fabric, s, `10.8.${i}.1`));
    try { await ready(m, 4000); } catch { /* counted as a failure below */ }
    if ((await linkedPeers(m)).includes(s.peerId)) authed++;
  }
  note(`${authed}/${ROUNDS} members authenticated while ${ROUNDS * 4 + UNVER} flood connections churned`);
  assert(authed === ROUNDS, `${ROUNDS - authed} member(s) denied service under sustained flood`);
});

await test("a leaked contact secret cannot lock members out of the verified budget", async () => {
  // The same failure one tier up: an attacker with the leaked address can promote into
  // the verified tier and stall, so if promote() only refused when full, a few hundred
  // could lock every real member out. The verified tier evicts too. The attacker is a real
  // node holding the secret whose socket drops everything after msg1.
  const VER = 6;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 1024, perSource: 1024, verified: VER }));
  for (let i = 0; i < VER * 3; i++) {
    const d = silentDial(fabric, s.driver.portOf("tcp"), `10.6.6.${i}`);
    // A dialer that opens under the real secret and then stalls needs a real msg1, which
    // only a real node can build, so use one and cut its socket after the first write. An
    // `InjectedChannels` factory answers its dial with the gated wrapper.
    const factory = new InjectedChannels();
    const a = keep(await makeTransportHost({ channels: factory, contactSecret: CONTACT }));
    let wrote = 0;
    const raw = fabric.connect(`tcp://10.6.7.${i}:${s.driver.portOf("tcp")}`);
    const gated = {
      remoteAddr: raw.remoteAddr,
      send: (b) => { if (++wrote <= 1) raw.send(b); },
      buffered: () => raw.buffered(),
      stream: raw.stream,
      onData: (cb) => raw.onData(cb),
      onClose: (cb) => raw.onClose(cb),
      close: (g) => raw.close(g),
    };
    await factory.dial(a, s.peerId, gated, CONTACT);
    d.ch.onClose(() => {});
  }
  await sleep(500);

  // A real member must still complete.
  const m = keep(await member(fabric, s, "10.7.7.7"));
  await ready(m, 4000);
  note(`after ${VER * 3} credentialled stalls against a ${VER}-slot verified budget, member got in`);
  assert((await linkedPeers(m)).includes(s.peerId),
    "A MEMBER WAS LOCKED OUT by a saturated verified budget");
});

await test("the budget bounds links PAST the handshake, not just into it", async () => {
  // The tiers above bound who gets in. Releasing the slot at authentication would let
  // anyone who can complete a handshake hold unlimited links, each with its own framer,
  // session keys, timers and buffers. The slot is held for the link's life, in a third
  // tier that evicts its stalest member like the other two.
  const AUTHED = 3;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 1024, perSource: 1024, verified: 256, authed: AUTHED }));
  let everSaw = 0;
  for (let i = 0; i < AUTHED * 3; i++) {
    const m = keep(await member(fabric, s, `10.10.${i}.1`));
    try { await ready(m, 4000); } catch { /* counted below */ }
    if ((await linkedPeers(m)).includes(s.peerId)) everSaw++;
    await sleep(30);
  }
  const held = (await linkedPeers(s)).length;
  note(`${AUTHED * 3} members authenticated against a ${AUTHED}-slot authed budget; ${held} link(s) held, ${everSaw} got in`);
  assert(everSaw === AUTHED * 3, `${AUTHED * 3 - everSaw} member(s) refused at the door — the authed tier must evict, not refuse`);
  assert(held <= AUTHED, `${held} authenticated links held against a budget of ${AUTHED}`);
});

await test("a full authed budget sheds the QUIETEST link, not the oldest", async () => {
  // Everyone in the authed tier has proved the same thing, so admission order says nothing
  // about which link to keep. Evicting by it would let anyone who can complete a handshake
  // push established peers off one fresh connection at a time, and the busiest peer is
  // often the oldest.
  const AUTHED = 2;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 1024, perSource: 1024, verified: 256, authed: AUTHED }));
  const busy = keep(await member(fabric, s, "10.13.1.1"));
  await ready(busy, 4000);
  const quiet = keep(await member(fabric, s, "10.13.2.1"));
  await ready(quiet, 4000);
  // The busy link is also the oldest, so this tests the policy, not arrival order.
  await busy.request(s.peerId, PROTO, Uint8Array.from([1]), 4000);

  const late = keep(await member(fabric, s, "10.13.3.1"));
  await ready(late, 4000);
  await sleep(200);
  const held = await linkedPeers(s);
  note(`authed budget ${AUTHED}, held ${held.length}: busy=${held.includes(busy.peerId)} ` +
       `quiet=${held.includes(quiet.peerId)} late=${held.includes(late.peerId)}`);
  assert(held.includes(late.peerId), "the newcomer must still get in — the tier evicts, it does not refuse");
  assert(held.includes(busy.peerId),
    "A LINK CARRYING TRAFFIC WAS EVICTED for a newcomer — eviction must follow activity, not admission order");
  assert(!held.includes(quiet.peerId), `${held.length} link(s) held against a budget of ${AUTHED}`);
});

await test("the per-source cap still bites under flood", async () => {
  // Per-source is not evictable: one address at its limit is refused outright, never
  // allowed to push a different address out.
  const PER = 8;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 1024, perSource: PER, verified: 256 }));
  const noisy = [];
  for (let i = 0; i < PER + 5; i++) noisy.push(silentDial(fabric, s.driver.portOf("tcp"), "10.3.3.3"));
  const quiet = silentDial(fabric, s.driver.portOf("tcp"), "10.3.3.4");
  await sleep(400);
  const refused = noisy.filter((d) => d.closed).length;
  note(`one source opened ${PER + 5}; ${refused} refused, ${PER + 5 - refused} held`);
  assert(refused === 5, `per-source cap leaked: ${refused} refused, want 5`);
  assert(!quiet.closed, "a different source must be unaffected by a noisy one");
});

await test("the HOST's own link table is bounded, under every tier the guest enforces", async () => {
  // The tiers above are policy in the transport guest, since only it can see "half-open"
  // and "authenticated". But a socket costs the host a descriptor and a table entry as soon
  // as it is accepted, before the guest sees it, so a wedged or hostile occupant that never
  // refuses would spend host memory the tiers cannot bound. `maxRawLinks` is the ceiling
  // under them, set here far below the budgets so the driver's ceiling is what applies.
  const RAW = 6;
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 1024, perSource: 1024, verified: 256 }, { maxRawLinks: RAW }));
  const dials = [];
  for (let i = 0; i < RAW * 3; i++) dials.push(silentDial(fabric, s.driver.portOf("tcp"), `10.11.${i}.1`));
  await sleep(300);
  const held = dials.filter((d) => !d.closed).length;
  note(`${RAW * 3} connections against a ${RAW}-link driver ceiling; ${held} held`);
  // The driver refuses instead of evicting: eviction is a policy about which link to keep,
  // which this layer cannot judge. Set this far above the guest's tiers, it never limits a
  // healthy node.
  assert(held <= RAW, `the driver held ${held} raw links against a ceiling of ${RAW}`);
  assert(dials.slice(0, RAW).every((d) => !d.closed), "the links inside the ceiling must be kept");
  assert(dials.slice(RAW).every((d) => d.closed), "a connection past the ceiling must be closed, not stranded open");

  // A closing link frees its entry, or the first burst would lock the node out
  // permanently.
  for (const d of dials.slice(0, RAW)) d.ch.close(false);
  await sleep(200);
  const after = silentDial(fabric, s.driver.portOf("tcp"), "10.12.0.1");
  await sleep(200);
  assert(!after.closed, "a released raw link must free its slot for the next connection");
});

await test("one peer's pipeline cannot spend the host calls every other link needs", async () => {
  // A request passed to `link/deliver` holds one of the transport's host calls until its
  // claimant answers, and the next record on any link needs one too. The worst claimant
  // never answers, so this one holds everything it gets: a peer flooding it must be refused
  // past its share (answered empty at once) while another peer's request still gets through.
  const fabric = new LoopbackChannels();
  const held = [];
  let answering = false;
  // `link/deliver` is `[claimLen u8][claim]` followed by the whole realm argument,
  // `[attribution 32][payload ...]`, so this stand-in claimant reads the sender and the
  // request from it as a claimant's realm would. The length byte's high bit says the
  // sender wants no reply.
  const ATTR = 32;
  const standIn = (name, answer, payload) => {
    if (name !== "link/deliver") return answer;
    const framed = payload.subarray(1 + (payload[0] & 0x7f));
    return answering
      ? Promise.resolve(framed.slice(ATTR))
      : new Promise((resolve) => {
        held.push({ from: Buffer.from(framed.subarray(0, ATTR)).toString("hex"), resolve });
      });
  };
  let closed = 0;
  const s = keep(await server(fabric, undefined, { app: false, onHostAnswer: standIn, onLinkClosed: () => { closed++; } }));
  const flooder = keep(await member(fabric, s, "10.20.0.1"));
  const other = keep(await member(fabric, s, "10.21.0.1"));
  await ready(flooder, 4000);
  await ready(other, 4000);

  const FLOOD = 300; // past the host's per-realm call ceiling
  for (let i = 0; i < FLOOD; i++) await flooder.sendNoReply(s.peerId, PROTO, Uint8Array.of(i & 255));
  const refused = await flooder.request(s.peerId, PROTO, Uint8Array.of(1), 3000);
  const flooded = held.filter((d) => d.from === flooder.peerId).length;
  note(`${FLOOD} pipelined requests at a claimant that never answers: ${flooded} delivered`);
  assert(flooded > 0 && flooded < FLOOD, `the flood must be windowed, got ${flooded} of ${FLOOD} delivered`);
  assert(refused.length === 0, "a request past the peer's share is answered empty, not left to its deadline");

  await other.sendNoReply(s.peerId, PROTO, Uint8Array.of(2));
  await until(() => held.some((d) => d.from === other.peerId), 2000, "the other peer's request to be delivered");
  assert((await linkedPeers(s)).length === 2 && closed === 0, "neither link may be lost to the flood");

  // Answers give the room back: the flooder is served again.
  answering = true;
  for (const d of held.splice(0)) d.resolve(new Uint8Array(0));
  const echoed = await flooder.request(s.peerId, PROTO, Uint8Array.of(3), 3000);
  assert(echoed.length === 1 && echoed[0] === 3, "an answered delivery must give its room back");
});

await test("a read full of tiny records holds the realm for a few of them at a time", async () => {
  // A peer can fill one read with thousands of records, and nothing else on the node ran
  // until the last was decoded. The read is handed over whole, as a socket would, and the
  // host's own op, queued behind it, must not wait for all of it.
  const factory = new InjectedChannels(), dialer = new InjectedChannels();
  let opens = 0;
  const s = keep(await makeTransportHost({
    channels: factory, app: false, onHostCall: (name) => { if (name === "crypto/aes256gcm/open") opens++; },
  }));
  const peer = keep(await makeTransportHost({ channels: dialer }));
  // Two ends of a byte stream; `held` gathers what the peer writes into one read.
  const end = () => ({ stream: true, remoteAddr: "10.30.0.1", data: null, cls: null, buffered: () => 0, close() {},
    onData(cb) { this.data = cb; }, onClose(cb) { this.cls = cb; } });
  const near = end(), far = end();
  let held = null;
  far.send = (b) => { const c = Uint8Array.from(b); if (held) held.push(c); else queueMicrotask(() => near.data(c)); };
  near.send = (b) => { const c = Uint8Array.from(b); queueMicrotask(() => far.data(c)); };
  factory.give(near, { listener: "tcp" });
  await dialer.dial(peer, s.peerId, far);
  await until(async () => (await linkedPeers(s)).length === 1 && (await linkedPeers(peer)).length === 1, 4000, "the link");
  const N = 1000;
  held = [];
  for (let i = 0; i < N; i++) await peer.sendNoReplyAsHost(s.peerId, PROTO, Uint8Array.of(1));
  const read = Buffer.concat(held);
  opens = 0;
  near.data(new Uint8Array(read));
  await linkedPeers(s);
  const first = opens;
  near.cls(); // the socket goes with most of the read still to decode
  await until(() => opens === N, 4000, "every record");
  note(`${first} of ${N} records opened before the host's own op was answered`);
  assert(first > 0 && first <= 64, `the host's op waited for ${first} records of ${N}`);
  await until(async () => (await linkedPeers(s)).length === 0, 1000, "the close, behind the read");
});

await test("an unverified connection is dropped on the SHORT deadline", async () => {
  // A stranger holds a slot for the unverified deadline, not the full handshake one.
  // Measured, not copied, since the constants live in the transport bundle.
  const fabric = new LoopbackChannels();
  const s = keep(await server(fabric, { unverified: 8, perSource: 8, verified: 8 }));
  const d = silentDial(fabric, s.driver.portOf("tcp"), "10.4.4.4");
  const t0 = Date.now();
  await until(() => d.closed, 15000, "an unproven connection to be dropped on its deadline");
  const unverifiedMs = Date.now() - t0;
  note(`unverified deadline measured at ~${unverifiedMs}ms`);
  assert(unverifiedMs >= 200, "the deadline must not be so short that a slow member cannot finish");
  assert(unverifiedMs <= 6000, `an unproven connection held its slot for ${unverifiedMs}ms — too long`);
  globalThis.__unverifiedMs = unverifiedMs;
});

await test("sustained-rate headroom", async () => {
  // What the constants allow, as a rate: a flood must exceed this to keep the unverified
  // budget saturated, and even then eviction (above) keeps members unaffected.
  const defaults = verifyBundle(realSodium, transportBlob).manifest.guest.config;
  const deadlineMs = globalThis.__unverifiedMs ?? 2000;
  const rate = defaults.maxHalfOpenUnverified / (deadlineMs / 1000);
  note(`unverified budget ${defaults.maxHalfOpenUnverified} / ~${deadlineMs}ms ` +
       `= ${rate.toFixed(0)} conn/s to saturate`);
  note(`verified budget ${defaults.maxHalfOpenVerified}, reachable only with the contact secret`);
  assert(rate >= 100, `saturation rate ${rate}/s is too easy to reach`);
  assert(defaults.maxHalfOpenVerified >= 64, "the members' budget should not be tight");
});

summary("transport load behaviour");
