// Link bookkeeping, per-node state and the entrypoint. Last in the concatenation, since
// it declares the state the earlier parts read at runtime.

// ── per-host state, read from the preamble ───────────────────────────────────
// Built during load, so invalid config fails the load (§12.4). The identity comes from
// `HOST`: the key `identity/sign` signs with (§12.2).

const ownId = HOST.identity;            // the node channel public key, hex
const ownPk = fromHex(ownId);           // the same, 32 bytes
const ZERO32 = new Uint8Array(32);

const hex32 = (v) => typeof v === "string" && v.length === 64 && !/[^0-9a-f]/.test(v);

// Network separation, bound into the handshake root. Absent selects the public network.
if (LOCAL.networkKey !== undefined && !hex32(LOCAL.networkKey)) {
  throw new Error("transport: config networkKey must be 64 lowercase hex characters");
}
const networkKey = LOCAL.networkKey === undefined ? ZERO32 : fromHex(LOCAL.networkKey);

// The inbound gate (§12.6.3). A node has one by default, the key's own (ake.js
// `keySecret`), so nobody it has not given its address to is answered; config
// `contactSecret` names another in hex, or "open" for none, which answers anyone. The
// host-only `contact` op reads it and sets it at runtime. Null is the key's own.
let contactSecret = null;
if (LOCAL.contactSecret === "open") contactSecret = ZERO32;
else if (LOCAL.contactSecret !== undefined) {
  if (!hex32(LOCAL.contactSecret)) {
    throw new Error("transport: config contactSecret must be 64 lowercase hex characters, or \"open\"");
  }
  contactSecret = fromHex(LOCAL.contactSecret);
}
/** The contact secret in force: all zero for an open node. */
async function ownSecret() { return contactSecret ?? keySecret(); }
// More secrets a msg1 may open under beside the contact secret, such as one per room the
// app is in, which everyone who knows that room holds. The host-only `secrets` op names
// them. Each costs every accept one more trial open, so there are at most
// MAX_EXTRA_SECRETS.
const MAX_EXTRA_SECRETS = 16;
let extraSecrets = [];
/** What an accept's msg1 may open under (ake.js `acceptSecrets`), the contact secret first. */
async function acceptSecrets() { return [await ownSecret(), ...extraSecrets]; }

/** One policy number: the installation's override, else the author's signed default.
 *  Each bounds a resource, so a missing one fails the load instead of running unbounded. */
function policy(name) {
  const v = LOCAL[name] ?? APP[name];
  if (!Number.isFinite(v) || v < 0) {
    throw new Error(`transport: config ${name} must be a non-negative finite number`);
  }
  return v;
}

const connsPerPeer = Math.max(1, policy("connsPerPeer"));
// The admit lint's peers as hex keys, or null to admit everyone (`admits`, ake.js).
const configuredAdmitPeers = LOCAL.admitPeers ?? APP.admitPeers;
// Checked here, since a key that can never match refuses its peer in the silence every
// refusal is (ake.js `stall`).
if (!Array.isArray(configuredAdmitPeers) || !configuredAdmitPeers.every(hex32)) {
  throw new Error("transport: config admitPeers must be an array of keys, each 64 lowercase hex characters");
}
const admitPeers = configuredAdmitPeers.length > 0 ? new Set(configuredAdmitPeers) : null;
/** One cohort member as an operator types it: `pk[.secret]@dest`, where `.secret` is that
 *  peer's contact secret and `dest` is `[scheme://]host:port[/path]` (bare means tcp), or
 *  `relay+ws[s]://<key>[.<secret>]@host:port` for a peer reached through that relay
 *  (`relayAddr`). The host never reads it (§12.8). */
function peerRef(spec) {
  const bad = (why) => new Error(`transport: config peers entry ${JSON.stringify(spec)}: ${why}`);
  if (typeof spec !== "string" || spec.indexOf("@") < 0) throw bad("want pk[.secret]@dest");
  const at = spec.indexOf("@");
  const [pk, secret, ...extra] = spec.slice(0, at).trim().toLowerCase().split(".");
  if (!hex32(pk) || extra.length > 0) throw bad("the key must be 64 hex characters");
  if (secret !== undefined && !hex32(secret)) throw bad("the contact secret must be 64 hex characters");
  const where = spec.slice(at + 1).trim();
  const dest = where.includes("://") ? where : "tcp://" + where;
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^\s@/]+@)?(?:\[[^\]]+\]|[^\s:/[\]@]+):(\d{1,5})(?:\/\S*)?$/i.exec(dest);
  if (!m || Number(m[1]) < 1 || Number(m[1]) > 65535) throw bad("the destination must be [scheme://]host:port[/path]");
  if (dest.startsWith(RELAY_SCHEME) && !relayAddr(dest.slice(RELAY_SCHEME.length))) {
    throw bad("a relay must be relay+ws[s]://<key>[.<secret>]@host:port");
  }
  if (dest.startsWith(QUIC_SCHEME) && !quicTarget(dest)) throw bad("a quic destination must be quic://ip:port, an IP address");
  return { peer: fromHex(pk), secret: secret === undefined ? ZERO32 : fromHex(secret), dest };
}
const configuredPeers = LOCAL.peers ?? APP.peers;
if (!Array.isArray(configuredPeers)) throw new Error("transport: config peers must be an array");
const cohort = configuredPeers.map(peerRef);
const maxFrameBytes = policy("maxFrameBytes");
// Records waiting to be sealed, before any socket-side cap can see them.
const maxOutboundQueueBytes = 8 * maxFrameBytes;
const maxOutboundQueueSlices = 4096;
// A delivered request holds a host call and its bytes until answered, from the same budget
// every seal and open uses (HOST). Requests leave room in it for one max-size record, and
// each counts its bytes plus a per-call share (router.js `admits`).
const callWeight = HOST.maxOutstandingHostCallBytes / HOST.maxOutstandingHostCalls;
const maxRequestWeight = maxFrameBytes + PK_LEN + callWeight;
const deliveryWindow = HOST.maxOutstandingHostCallBytes - 2 * maxRequestWeight;
// An invocation's deadline runs from its admission and covers a deferred answer (§12.3),
// so a `ready` that waited the realm's whole ceiling would lose to it. It settles this far
// short of it instead; null is an unbounded realm.
const READY_MARGIN_MS = 250;
const readyCapMs = HOST.deadlineMs == null ? Infinity : Math.max(0, HOST.deadlineMs - READY_MARGIN_MS);
const maxPreAuthQueueSlices = Math.max(1, policy("maxPreAuthQueueSlices"));
const maxUnverified = policy("maxHalfOpenUnverified");
const maxPerSource = policy("maxHalfOpenPerSource");
const maxVerified = policy("maxHalfOpenVerified");
const maxAuthed = policy("maxAuthedLinks");
// Deadlines; 0 disables each.
// How long an authenticated link may carry no traffic.
const linkIdleTimeoutMs = policy("linkIdleTimeoutMs");
// How long a link may hear nothing before its keepalive looks at the line (ake.js `lookAtLine`).
const linkKeepaliveMs = policy("linkKeepaliveMs");
// How long an open correlation waits to hear from its peer (router.js `onWake`): the
// transport's bound on its own state, not the caller's deadline, which the host owns.
const requestTimeoutMs = policy("requestTimeoutMs");
// The whole pre-auth handshake, and an accept's shorter clock until a msg1 opens.
const handshakeTimeoutMs = policy("handshakeTimeoutMs");
const unverifiedTimeoutMs = policy("unverifiedTimeoutMs");
// Frames per direction between key ratchets; both ends must agree. The counter is a u32 in
// the record nonce (ake.js `aeadHead`), so a longer epoch would wrap it and reuse a nonce.
const rekeyAfterFrames = policy("rekeyAfterFrames");
if (!Number.isInteger(rekeyAfterFrames) || rekeyAfterFrames < 1 || rekeyAfterFrames > 2 ** 32) {
  throw new Error("transport: config rekeyAfterFrames must be an integer from 1 to 2^32");
}

// Every link by its platform id. An entry stays after teardown until its `linkClosed`
// reads why the link closed.
const linksById = new Map();

// ── deadlines ───────────────────────────────────────────────────────────────────
// Every link, correlation and `ready` waiter holds the `performance.now()` time it expires
// (`Infinity` for none). The host's single wake (§12.3) is armed for the soonest; each
// wake walks them all (`onWake`) and re-arms.
const now = () => performance.now();
/** A host call the budget refused is asked again after this long (`callRetried`). */
const RETRY_MS = 100;
const owed = [];        // those calls, for the next wake
let wakeAt = Infinity;  // when the armed wake fires
let armGen = 0;         // which arm is the latest, so a stale refusal changes nothing
let owedAt = Infinity;  // the latest arm was refused; the next event asks again for this
let walking = false;    // inside `onWake`, which arms once at the end

/** The time `ms` from now, with the wake armed to see it. */
function dueIn(ms) {
  const at = now() + ms;
  wakeBy(at);
  return at;
}

/** Make sure a wake comes by `at`. Where `at` puts off a deadline `was` that the wake is
 *  armed for, by more than was left of it, the wake is armed again for what is soonest now:
 *  one host call, where the stale wake would be an invocation that finds nothing due. A
 *  deadline that only creeps, as a busy connection's does, leaves the wake standing. */
function wakeBy(at, was) {
  if (was === wakeAt && at - was > was - now() && !walking && owed.length === 0) return onWake();
  if (at >= wakeAt) return;
  wakeAt = at;
  if (!walking) arm(at);
}

/** Make a host call whose answer nothing waits on. One the host-call budget refuses is
 *  asked again `RETRY_MS` later, until the host takes it: a close, say, which would
 *  otherwise leave its socket open. */
function callRetried(name, bytes) {
  try { void host.call(name, bytes).catch(() => {}); }
  catch { owed.push(() => callRetried(name, bytes)); dueIn(RETRY_MS); }
}

function arm(at) {
  const gen = ++armGen;
  owedAt = Infinity;
  const ms = Math.min(0x7fffffff, Math.max(0, Math.ceil(at - now())));
  const refused = () => {
    if (gen !== armGen) return;
    wakeAt = Infinity;
    owedAt = at;
  };
  try { void host.call(N_TIMER_ARM, argU32(ms)).catch(refused); } catch { refused(); }
}

/** Expire what is due and arm for the soonest remaining deadline; an early wake just
 *  re-arms. */
function onWake() {
  wakeAt = Infinity;
  walking = true;
  try {
    for (const call of owed.splice(0)) call();
    const t = now();
    wakeBy(reqres.onWake(t));
    wakeBy(core.checkReady(t));
    wakeBy(relays.onWake(t));
    wakeBy(udp.onWake(t));
    for (const link of linksById.values()) wakeBy(link.onWake(t));
  } finally {
    walking = false;
  }
  if (wakeAt < Infinity) arm(wakeAt);
}

// The link limiter (§12.6.2), in three tiers: `unverified` on accept, `verified` once a
// msg1 opens, `authed` for the link's whole life once the peer is proved. A full tier
// evicts its stalest member: longest waiting when half-open, longest quiet when authed
// (`touch`). The per-source cap spans all tiers and never evicts.
class LinkLimiter {
  constructor(maxUnverified, maxPerSource, maxVerified, maxAuthed) {
    this.maxPerSource = maxPerSource;
    this.max = { unverified: maxUnverified, verified: maxVerified, authed: maxAuthed };
    // One book per tier, in eviction order, keyed by the slot's `bookId`.
    this.books = { unverified: new Map(), verified: new Map(), authed: new Map() };
    this.nextId = 0;
    this.perSource = new Map();
  }

  acquire(source, evict) {
    if (source !== undefined && (this.perSource.get(source) || 0) >= this.maxPerSource) return null;
    if (!this.makeRoom("unverified")) return null;
    const slot = { source, tier: "unverified", released: false, evict, limiter: this, bookId: this.nextId++ };
    if (source !== undefined) this.perSource.set(source, (this.perSource.get(source) || 0) + 1);
    this.books.unverified.set(slot.bookId, slot);
    return slot;
  }

  /** A msg1 opened: move off the contended budget before the expensive work. */
  promote(slot) { return this.move(slot, "verified"); }

  /** The identity is proved and admitted. The slot stays until the link dies. */
  hold(slot) { return this.move(slot, "authed"); }

  /** Traffic on an authenticated link moves it to the tail, so a full tier sheds its
   *  quietest link, not its oldest busy one. */
  touch(slot) {
    if (slot.released || slot.tier !== "authed") return;
    this.books.authed.delete(slot.bookId);
    slot.bookId = this.nextId++;
    this.books.authed.set(slot.bookId, slot);
  }

  move(slot, tier) {
    if (slot.released || slot.tier === tier) return true;
    if (!this.makeRoom(tier)) return false;
    this.unbook(slot);
    slot.tier = tier;
    slot.bookId = this.nextId++;
    this.books[tier].set(slot.bookId, slot);
    return true;
  }

  /** Make room for one slot, evicting the stalest if full. False only for a zero budget. */
  makeRoom(tier) {
    const book = this.books[tier];
    if (book.size < this.max[tier]) return true;
    const victim = book.values().next().value;
    if (victim === undefined) return false;
    this.release(victim);
    try { victim.evict(); } catch { /* already gone */ }
    return true;
  }

  /** Remove from its tier and its source's count, permanently. */
  release(slot) {
    if (slot.released) return;
    this.unbook(slot);
    slot.released = true;
    if (slot.source === undefined) return;
    const n = this.perSource.get(slot.source);
    if (n <= 1) this.perSource.delete(slot.source); else this.perSource.set(slot.source, n - 1);
  }

  unbook(slot) {
    this.books[slot.tier].delete(slot.bookId);
  }
}

// ── the routing core ──────────────────────────────────────────────────────────

class Core {
  constructor() {
    this.connecting = new Map(); // peerId to Link[] (outbound, pre-auth)
    this.addrs = new Map();      // peerId to { dest, secret }: the address book
    this.readyWaiters = [];      // what `settleWhen` still waits on
    this.dialing = new Map();    // peerId to in-flight dial, so concurrent senders share one
    this.limiter = new LinkLimiter(maxUnverified, maxPerSource, maxVerified, maxAuthed);
  }

  static push(m, peerId, link) {
    const a = m.get(peerId);
    if (a) a.push(link);
    else m.set(peerId, [link]);
  }

  static drop(m, peerId, link) {
    const a = m.get(peerId);
    const i = a ? a.indexOf(link) : -1;
    if (i < 0) return;
    a.splice(i, 1);
    if (a.length === 0) m.delete(peerId);
  }

  /** Record one peer: where to reach it and its contact secret, empty for none. An empty
   *  `dest` is a peer this node cannot dial but `ready` still waits for. */
  addAddr(peerBytes, secret, dest) {
    this.addrs.set(toHex(peerBytes), { dest, secret: secret.length > 0 ? secret.slice() : ZERO32 });
  }

  /** Drop one peer: its address, and every link to it, dialing or up. */
  forgetPeer(peerId) {
    this.addrs.delete(peerId);
    for (const link of [...(this.connecting.get(peerId) || [])]) link.abort();
    const pool = router.pools.get(peerId);
    if (pool) {
      for (const link of [...pool.links, ...pool.held]) link.close();
    }
    // A peer connection still being negotiated has no data link to close it.
    const e = direct.byPeer.get(peerId);
    if (e && e.data === null) direct.drop(e);
  }

  /** Top a peer up to connsPerPeer outbound links, one dial per peer at a time. */
  dial(peerId) {
    const inFlight = this.dialing.get(peerId);
    if (inFlight) return inFlight;
    const done = this.dialNow(peerId).finally(() => this.dialing.delete(peerId));
    this.dialing.set(peerId, done);
    return done;
  }

  async dialNow(peerId) {
    const addr = this.addrs.get(peerId);
    // Unknown or undialable: the frame waits for an inbound link or is dropped.
    if (!addr || addr.dest === "") return;
    const have = router.linkCount(peerId) + (this.connecting.get(peerId) || []).length;
    for (let n = have; n < connsPerPeer; n++) {
      if (!(await this.dialDest(peerId, addr.dest, addr.secret))) return; // no route
    }
  }

  /** Open one outbound link to `peerId` at `dest`, through the relay a `relay+` one names.
   *  The link, or null for no route or a peer forgotten meanwhile. */
  async dialDest(peerId, dest, secret) {
    const relayed = dest.startsWith(RELAY_SCHEME);
    // A `quic://` link is this realm's own connection (udp.js `dialQuic`), not a host link.
    const quic = dest.startsWith(QUIC_SCHEME);
    const opened = relayed
      ? await relays.call(peerId, relayAddr(dest.slice(RELAY_SCHEME.length)))
      : quic
        ? (await udp.dialQuic(dest)) ?? { linkId: 0 }
        : { ...(await netLinkOpen(dest)), dest };
    if (opened.linkId === 0) return null;
    // Forgotten while the dial was in flight: nothing wants this link now.
    if (!this.addrs.has(peerId)) {
      if (quic) opened.channel.close(false);
      else netLinkClose(opened.linkId, false);
      return null;
    }
    const link = this.openLink({
      linkId: opened.linkId,
      stream: quic || opened.stream,
      channel: opened.channel,
      dest: quic ? "" : opened.dest,
      weDialed: true,
      linkSecret: secret,
      limiter: null,
      dialedPeerId: peerId,
      relayed,
    });
    if (quic) runOnQuic(link, opened.channel);
    return link;
  }

  /** An accepted channel or a fresh dial; `spec` passes through to `Link` whole. */
  openLink(spec) {
    const link = new Link({
      ...spec,
      onAuth: (pid, l) => this.onAuth(pid, l),
      onFrame: (pid, frame, pk, l) => (frame[0] === KIND_CTL ? this.onControl(pid, frame, l) : reqres.onFrame(pid, frame, pk, l)),
      onClose: (l) => this.forget(l),
      onDrop: (frame) => reqres.sentOn(frame, null),
    });
    linksById.set(link.linkId, link);
    // `connecting` steers outbound frames at a dial still handshaking.
    if (link.dialedPeerId) Core.push(this.connecting, link.dialedPeerId, link);
    return link;
  }

  /** A link authenticated, ending the peer's links to an earlier incarnation (`supersede`).
   *  A relayed one starts the move to a direct path; a direct one takes the requests held
   *  back from the relay (router.js `pumpRelayed`), and one this end accepted retires the
   *  relayed links it replaces (`retireRelayed`). */
  onAuth(peerId, link) {
    Core.drop(this.connecting, link.dialedPeerId, link);
    const routed = router.promote(peerId, link);
    this.supersede(peerId, link.peerIncarnation);
    if (!routed) return;
    if (link.relayed) { void direct.upgrade(peerId).catch(() => {}); return; }
    // The requests held back from the relay go out on the direct link.
    reqres.pumpRelayed(peerId);
    if (!link.weDialed) router.retireRelayed(peerId);
  }

  /** The peer's links to any incarnation but `incarnation` are ones an earlier run left
   *  without a goodbye, which a UDP path does not report until its idle timeout. They
   *  abort, failing what waits on them, and so does a direct path's negotiation over them. */
  supersede(peerId, incarnation) {
    const pool = router.pools.get(peerId);
    const left = [...pool.links, ...pool.held].filter((l) => l.peerIncarnation !== incarnation);
    if (left.length === 0) return;
    for (const l of left) {
      l.abort();
    }
    const e = direct.byPeer.get(peerId);
    if (e && e.data && e.data.closed) direct.drop(e);
  }

  /** The transport's own message from a peer (router.js `KIND_CTL`): a retire closes a link
   *  once another routes, and otherwise leaves it to the idle clock, and the rest are
   *  direct.js's signals. */
  onControl(peerId, frame, link) {
    const tag = frame[1];
    if (tag !== CTL_RETIRE) direct.receive(peerId, tag, frame.subarray(2));
    else if (router.replaced(peerId, link)) link.close();
  }

  /** A link leaving routing, as soon as it closes, not once its teardown has run. */
  forget(link) {
    Core.drop(this.connecting, link.dialedPeerId, link);
    router.remove(link);
    // Its queued frames move to another link to the peer. A dial that dies as the last way
    // to its peer fails what waits on it now, not at its timeout, a `dial` waiter too.
    const peerId = link.peerId || link.dialedPeerId;
    if (peerId) {
      if (!link.authed && router.linkCount(peerId) === 0 && !this.connecting.has(peerId)) {
        reqres.peerDown(peerId);
        this.checkReady();
      }
      for (const frame of link.takeQueued()) reqres.sentOn(frame, this.place(peerId, frame));
      // A link that broke, with no goodbye either way, fails what went out on it and is
      // unanswered now, not at its timeout, though the peer has other links: what it lost
      // gets no answer. A deliberate close leaves them, since the peer answers on another
      // link one it no longer routes (Router `sendOn`).
      if (!link.parting && !link.peerSaidGoodbye) reqres.linkDown(link);
    }
    // Left in `linksById`: `linkClosed` still has to ask why it closed.
  }

  /** Put a frame on a link that can carry it to `to`: an authenticated one, else the queue
   *  of a dial still handshaking. The link that took it, or false when there is neither. */
  place(to, frame) {
    const routed = router.send(to, frame);
    if (routed) return routed;
    const pool = this.connecting.get(to);
    if (!pool || pool.length === 0) return false;
    pool[0].send(frame);
    return pool[0];
  }

  /** Send to a peer, dialing first if nothing routes to it. Returns the link that took the
   *  frame; false means it was dropped for lack of a route. */
  async sendFrame(to, frame) {
    if (to === ownId) return false;
    const placed = this.place(to, frame);
    if (placed) return placed;
    if (!this.addrs.has(to)) return false;
    await this.dial(to);
    return this.place(to, frame);
  }

  /** Settle `d` with `answer()` once `check()` holds, or after `ms`. Whatever can make it
   *  hold calls `checkReady`. */
  settleWhen(d, check, answer, ms) {
    if (check()) d.resolve(answer());
    else this.readyWaiters.push({ d, check, answer, due: dueIn(ms) });
  }

  /** Settle `d` once every known peer is authenticated, or the deadline passes. */
  ready(d, timeoutMs) {
    const targets = [...this.addrs.keys()].filter((p) => p !== ownId);
    for (const p of targets) void this.dial(p);
    this.settleWhen(d, () => targets.every((p) => router.linkCount(p) >= 1), () => EMPTY, Math.min(timeoutMs, readyCapMs));
  }

  /** Dial one peer and settle `d` with `[1]` once it is linked, else `[0]`: as soon as no
   *  dial to it is left, or at the deadline. */
  dialPeer(d, peerId, timeoutMs) {
    const linked = () => router.linkCount(peerId) >= 1;
    // Not settled before the dial is under way: until then nothing is connecting yet.
    let dialed = false;
    this.settleWhen(d, () => linked() || (dialed && !this.connecting.has(peerId)),
      () => Uint8Array.of(linked() ? 1 : 0), Math.min(timeoutMs, readyCapMs));
    if (linked()) return;
    void this.dial(peerId).catch(() => {}).finally(() => {
      dialed = true;
      this.checkReady();
    });
  }

  /** Settle each waiter whose peers are up, or whose deadline has passed, with its answer.
   *  Returns the soonest deadline still waiting. */
  checkReady(t = now()) {
    let next = Infinity;
    for (const w of [...this.readyWaiters]) {
      if (!w.check() && t < w.due) { next = Math.min(next, w.due); continue; }
      this.readyWaiters.splice(this.readyWaiters.indexOf(w), 1);
      w.d.resolve(w.answer());
    }
    return next;
  }
}

const router = new Router();
const reqres = new ReqRes();
const core = new Core();
const direct = new Direct();
const udp = new Udp();
const relays = new Relays();
for (const p of cohort) core.addAddr(p.peer, p.secret, p.dest);

// ── the entrypoints ───────────────────────────────────────────────────────────
//
// Two callers, each at its own entrypoint (§12.3): the host, `onHost(body)`, with platform
// events and operator ops, and an app on this node, `onApp(app, body)`, which may only name
// APP_OPS. No peer reaches the transport this way: it claims no protocol. Each body is an
// op envelope `[opLen u8][op][args]` (`readOp`). Ops whose answer comes in a later
// invocation use `defer()`, so they do not hold the realm's queue (realm-queue.ts).

// Answer on a later turn; `__deferred` tells the host the realm is free.
const defer = () => {
  globalThis.__deferred = true;
  return Promise.withResolvers();
};

const ops = Object.create(null);
function entry(name, fn) { ops[name] = fn; }

/** The ops an app may name; null-prototype, so `toString` is not one. */
const APP_OPS = Object.assign(Object.create(null), { send: 1, peers: 1 });

/** Run one op of `body` for `caller`, the host's zero id or an app's; an app may name only
 *  APP_OPS. */
function runOp(body, caller, app) {
  if (owedAt < Infinity) wakeBy(owedAt);
  const { op, args } = readOp(body);
  // Only the host reaches onHost, so this is a real boundary.
  if (app && !APP_OPS[op]) throw new Error("transport: '" + op + "' is the host's, not an app's");
  const fn = ops[op];
  if (!fn) throw new Error("transport: no op '" + op + "'");
  return fn(new Reader(args), caller) || EMPTY;
}

const HOST_ID = new Uint8Array(32);
function onHost(body) { return runOp(body, HOST_ID, false); }
function onApp(app, body) { return runOp(body, app, true); }

/** The realm's wake (§12.3): walk the deadlines (`onWake`). */
entry("wake", () => { onWake(); });

/** What the per-source cap counts an accepted socket's address by (§12.6.2): an IPv4
 *  address, or an IPv6 address's /64, since one machine is routinely given a whole /64 and
 *  would otherwise be a source per address it cares to send from. */
function sourceOf(addr) {
  const v4 = /^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)$/i.exec(addr);
  if (v4 || !addr.includes(":")) return v4 ? v4[1] : addr;
  const b = ipv6Bytes(addr.toLowerCase().replace(/%.*$/, ""));
  return [0, 2, 4, 6].map((at) => readU16BE(b, at).toString(16)).join(":") + "::/64";
}

/** Platform-opened link event (§12.2): an accepted socket, or a WebRTC data channel that
 *  arrived through the negotiation link named by `via`. */
entry("linkOpen", (r) => {
  const linkId = r.u32();
  const stream = r.u8() === 1;
  const listener = r.blob();
  const via = r.u32();
  const source = r.blob();
  if (via !== 0) { direct.bindData(via, linkId, stream); return; }
  core.openLink({
    linkId, weDialed: false, stream,
    listener: listener.length > 0 ? utf8Decode(listener) : "",
    dest: "",
    linkSecret: null,
    acceptSecrets,
    source: source.length > 0 ? sourceOf(utf8Decode(source)) : undefined,
    limiter: core.limiter, // accepts spend half-open budget; dials do not
    dialedPeerId: null,
  });
});

/** Bytes from one socket read, answered once decoded; decoded requests go out as their
 *  own `link/deliver` calls. `[1]` asks for the event again, with no bytes, for frames the
 *  read holds past what one decodes. */
entry("linkBytes", async (r) => {
  const link = linksById.get(r.u32());
  if (!link) return EMPTY; // an async op bypasses `runOp`'s `|| EMPTY`
  await link.onWire(r.blob());
  return link.unread ? Uint8Array.of(1) : EMPTY;
});

/** The socket closed. Answers `[severity u8][reason utf8]` (`closeReason`, ake.js), once
 *  per link. */
entry("linkClosed", (r) => {
  const link = channelClosed(r.u32());
  if (!link) return EMPTY;
  const why = link.closeReason;
  return concatBytes([Uint8Array.of(ROUTINE_REASONS.has(why) ? 0 : 1), utf8Encode(why)]);
});

/** A link's channel went away: tell the link, and forget it. */
function channelClosed(linkId) {
  const link = linksById.get(linkId);
  if (!link) return null;
  link.onChannelClosed();
  linksById.delete(linkId);
  return link;
}

/** A link this realm runs itself (udp.js) went away, which no `linkClosed` will say: on a
 *  later turn, behind what it still decodes, as the host would. Its reason goes unprinted,
 *  having no host to print it. */
function localClosed(linkId) {
  void Promise.resolve(linksById.get(linkId)?.reading).then(() => channelClosed(linkId));
}

/** The turn a link of this realm's own asked for (udp.js `nextTurn`). */
entry("turn", () => { udp.onTurn(); });

/** What the host's datagram sockets read since the last of these (udp.js). */
entry("datagrams", (r) => { udp.onDatagrams(r); });

/** App-facing send, deferred: the response is another invocation of this realm. */
entry("send", (r, caller) => {
  const noReply = r.u8() === 1;
  // Views, copied into the frame synchronously by `request`. Checked before any copy, and
  // loud: a caller error.
  const to = r.peer("send");
  const proto = r.blob();
  const payload = r.blob();
  if (proto.length > 0xff) throw new Error("transport: protocol id too long");
  if (REQ_HEAD_LEN + proto.length + payload.length > maxFrameBytes - TAG_LEN) {
    throw new Error("transport: send over the frame cap");
  }
  if (noReply) {
    reqres.request(null, toHex(to), proto, payload, true);
    return Uint8Array.of(1);
  }
  const d = defer();
  reqres.request(d, toHex(to), proto, payload, false);
  return d.promise;
});

/** Add one peer: key, contact secret (empty, or 32 zero bytes, for none) and destination
 *  (`addAddr`). */
entry("addr", (r) => {
  const peer = r.peer("addr");
  const secret = r.blob();
  if (secret.length !== 0 && secret.length !== PK_LEN) throw new Error("transport: addr needs a 32-byte contact secret, or none");
  const dest = utf8Decode(r.blob());
  if (dest.startsWith(QUIC_SCHEME) && !quicTarget(dest)) throw new Error("transport: addr: a quic destination must be quic://ip:port, an IP address");
  core.addAddr(peer, secret, dest);
});

/** Dial one known peer, `[peer 32][timeout u32]`: answers `[1]` once it is linked, `[0]`
 *  when it cannot be reached or the timeout passes (`dialPeer`). Deferred. */
entry("dial", (r) => {
  const peer = r.peer("dial");
  const d = defer();
  core.dialPeer(d, toHex(peer), r.u32());
  return d.promise;
});

/** The ICE servers this node uses toward one peer, `[peer 32]`, as RTCConfiguration
 *  `iceServers` JSON: so the host's own peer connections (a call's media) ask the same
 *  STUN as the transport's (`iceServersFor`, direct.js). */
entry("ice", (r) => {
  return utf8Encode(JSON.stringify(direct.iceServersFor(toHex(r.peer("ice")))));
});

/** Register on the relay at this `ws[s]://<key>[.<secret>]@host:port` (`relayAddr`), so
 *  peers can reach this node through it, leaving any other; empty leaves (relay.js). An
 *  optional second text is the relay's contact secret in hex, for a private one, so it
 *  need not travel in the URL. Answers `relayState` as it stands once the attempt is over,
 *  or once `ready`'s cap has passed, since a relay that refuses the node says nothing
 *  until the handshake deadline. Deferred: registering waits on the relay link's
 *  handshake, which comes in later invocations. */
entry("relay", (r) => {
  const url = utf8Decode(r.blob());
  const secret = r.more() ? utf8Decode(r.blob()).trim().toLowerCase() : null;
  if (url !== "" && !relayAddr(url)) throw new Error("transport: relay needs ws[s]://<key>[.<secret>]@host:port, with no path");
  if (secret !== null && !hex32(secret)) throw new Error("transport: a relay secret must be 64 hex characters");
  const d = defer();
  let over = false;
  core.settleWhen(d, () => over, () => Uint8Array.of(relays.state()), readyCapMs);
  // A failed attempt already shows in `relayState` (a redial is due), so it answers as one.
  void relays.join(url, secret === null ? null : fromHex(secret)).catch(() => {}).finally(() => {
    over = true;
    core.checkReady();
  });
  return d.promise;
});

/** Hand one blob to the home relay, unread (relay.js `tell`): what the relay offers beside
 *  calls, such as rooms, is the host's and the relay's. Answers `[1]` once it is on the
 *  wire, `[0]` when there is no registered home relay to take it. The relay's own come
 *  back through `link/status` (`statusChanged`). Deferred. */
entry("tell", (r) => {
  const bytes = r.blob();
  if (1 + bytes.length > maxFrameBytes - TAG_LEN) throw new Error("transport: tell over the frame cap");
  const d = defer();
  relays.tell(bytes).then((went) => d.resolve(Uint8Array.of(went ? 1 : 0)), d.reject);
  return d.promise;
});

/** `[state u8]`: 0 no relay, 1 registered on it, 2 waiting to redial it. */
entry("relayState", () => Uint8Array.of(relays.state()));

/** The inbound contact secret (§12.6.3): with a blob, set it first, 32 bytes, or none for
 *  an open node. Answers the one in force, which the node's address carries
 *  (`pk.secret@dest`), empty when the node is open. Deferred: the key's own is derived by
 *  a host call. */
entry("contact", (r) => {
  if (r.more()) {
    const secret = r.blob();
    if (secret.length !== 0 && secret.length !== PK_LEN) {
      throw new Error("transport: contact needs 32 bytes, or none for an open node");
    }
    contactSecret = secret.length === 0 ? ZERO32 : secret.slice();
  }
  const d = defer();
  ownSecret().then((s) => d.resolve(bytesCompare(s, ZERO32) === 0 ? EMPTY : s), d.reject);
  return d.promise;
});

/** The secrets a msg1 may also open under, `[secret 32]*` in one blob, the whole list each
 *  time, empty for none. Whoever holds one is answered as if it held the contact secret: a
 *  room's secret, say, for everyone who knows that room. Links already up stay up. */
entry("secrets", (r) => {
  const bytes = r.blob();
  if (bytes.length % PK_LEN !== 0) throw new Error("transport: secrets needs 32-byte secrets");
  if (bytes.length / PK_LEN > MAX_EXTRA_SECRETS) throw new Error(`transport: at most ${MAX_EXTRA_SECRETS} secrets`);
  const next = [];
  for (let off = 0; off < bytes.length; off += PK_LEN) next.push(bytes.slice(off, off + PK_LEN));
  extraSecrets = next;
});

/** A `udp` listener's socket, `[socket u32][label text]`, bound for this occupant: the one
 *  labelled `quic` listens for QUIC (udp.js `QuicListener`), and any other is closed. */
entry("listening", (r) => {
  const socket = r.u32();
  if (utf8Decode(r.blob()) === LISTENER_QUIC) void udp.listenQuic(socket);
  else udp.close(socket);
});

/** Forget one peer: its address, and every link to it (`forgetPeer`). */
entry("forget", (r) => {
  core.forgetPeer(toHex(r.peer("forget")));
});

/** Wait until every known peer is linked, or the deadline passes. */
entry("ready", (r) => {
  const d = defer();
  core.ready(d, r.u32());
  return d.promise;
});

/** The peers holding an authenticated link, as raw 32-byte keys. */
entry("peers", () => {
  const out = [];
  for (const pool of router.pools.values()) out.push(pool.links[0].peerPubkey);
  return concatBytes(out);
});

/** The same peers with how each is reached, `[key 32][direct u8]` apiece: 1 while a direct
 *  link carries the peer's traffic, 0 while a relay forwards it (§12.7). */
function routes() {
  const out = [];
  for (const pool of router.pools.values()) out.push(pool.links[0].peerPubkey, Uint8Array.of(pool.direct > 0 ? 1 : 0));
  return concatBytes(out);
}
entry("routes", routes);

/** What `link/status` says, by its first byte: this node's standing, or what the home
 *  relay told it (relay.js `told`). */
const STATUS_LINKS = 0, STATUS_RELAY = 1;

/** The home relay's state changed (relay.js), or a peer's links did (router.js): tell the
 *  host both, `[STATUS_LINKS][relay u8]` with the byte `relayState` answers and then what
 *  `routes` answers. Once the turn is over, since a pool is not whole between two steps of
 *  one. */
let statusDue = false;
function statusChanged() {
  if (statusDue) return;
  statusDue = true;
  void Promise.resolve().then(() => {
    statusDue = false;
    return host.call(N_LINK_STATUS, [Uint8Array.of(STATUS_LINKS, relays.state()), routes()]);
  }).catch(() => {});
}

// No `shutdown` op: the host closes its own sockets and timers (services/link.ts `close`).
