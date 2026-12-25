// Link router + request/response layer (§12.6): correlation and protocol ids.

/** A frame's first byte: a request, a response, or one of the transport's own messages
 *  between two nodes, `[KIND_CTL][tag u8][body]`. */
const KIND_REQ = 0x00, KIND_RES = 0x01, KIND_CTL = 0x02;
/** OR'd into a request's kind when it wants no response. */
const FLAG_NO_REPLY = 0x80;
/** The control tag asking the peer to close the relayed link it arrived on, since a
 *  direct one has replaced it. direct.js's signals are the other tags, all letters, so this
 *  one is none. */
const CTL_RETIRE = 0x00;

// ── the router ────────────────────────────────────────────────────────────────

class Router {
  constructor() {
    // By peerId: { links: routable Link[], direct: how many of them lead, held: links read
    // but no longer written, next: round-robin cursor }. Direct links come before relayed
    // ones, and a peer is here exactly while it has a routable link.
    this.pools = new Map();
  }

  linkCount(peerId) { return this.pools.get(peerId)?.links.length ?? 0; }
  hasDirect(peerId) { return (this.pools.get(peerId)?.direct ?? 0) > 0; }
  /** Whether the peer is reached only through relays: it routes through relays alone, or
   *  routes nowhere yet and its address is a relay's, so its first link will be relayed. */
  relayedOnly(peerId) {
    const pool = this.pools.get(peerId);
    return pool ? pool.direct === 0 : core.addrs.get(peerId)?.dest.startsWith(RELAY_SCHEME) === true;
  }

  /** Round-robin over the direct links, or over the relayed ones when there is none,
   *  answering the link that took the frame or false. */
  send(to, frame) {
    const pool = this.pools.get(to);
    // Empty only inside `promote`, while a tie-break loser passes its queue on.
    if (!pool || pool.links.length === 0) return false;
    const i = pool.next % (pool.direct || pool.links.length);
    pool.next = i + 1;
    const link = pool.links[i];
    link.send(frame);
    return link;
  }

  /** Send on `link` while `send` could pick it, else as `send` does. An answer goes back
   *  the way its request came, so a path the peer left without a goodbye, still held until
   *  it times out, takes none of the answers meant for the links the peer uses now. */
  sendOn(to, link, frame) {
    const pool = this.pools.get(to);
    const i = pool ? pool.links.indexOf(link) : -1;
    if (i < 0 || i >= (pool.direct || pool.links.length)) return this.send(to, frame);
    link.send(frame);
    return true;
  }

  /** Send on the peer's first link, for frames that must arrive in the order they were
   *  sent: two links deliver in no order between them. */
  sendInOrder(to, frame) {
    const pool = this.pools.get(to);
    if (!pool || pool.links.length === 0) return false;
    pool.links[0].send(frame);
    return true;
  }

  /** Add a newly authenticated link, after the double-connect tie-break, which compares
   *  it only with links of its own kind and the peer's same incarnation: a relayed link and
   *  a direct one are two paths, and a link to an earlier run of the peer is one it left
   *  (core.js `supersede`), not a double connect: the link kept is the one whose dialer is
   *  the lexicographically smaller identity. A peer's first link marks it up. False when
   *  the link lost the tie-break, and so does not route. */
  promote(peerId, link) {
    let pool = this.pools.get(peerId);
    const rival = pool && pool.links.find((l) => l.weDialed !== link.weDialed && l.relayed === link.relayed
      && l.peerIncarnation === link.peerIncarnation);
    if (rival) {
      if (link.weDialed !== (bytesCompare(ownPk, link.peerPubkey) < 0)) { this.retire(pool, link); return false; }
      Router.unlist(pool, rival);
      this.retire(pool, rival);
    }
    const up = !pool;
    if (up) { pool = { links: [], direct: 0, held: [], next: 0 }; this.pools.set(peerId, pool); }
    Router.list(pool, link);
    if (up) core.checkReady();
    statusChanged();
    return true;
  }

  static list(pool, link) {
    if (link.relayed) { pool.links.push(link); return; }
    pool.links.splice(pool.direct++, 0, link);
  }
  static unlist(pool, link) {
    const i = pool.links.indexOf(link);
    if (i < 0) return false;
    pool.links.splice(i, 1);
    if (!link.relayed) pool.direct--;
    return true;
  }

  /** A link that lost the tie-break leaves routing at both ends, and each reads it on, as
   *  the other may have sent on it before it saw the winner. The end that dialed it hands
   *  what it still queued to the winner and asks the other to close it, which that does
   *  behind the last record it sent (core.js `onControl`). */
  retire(pool, loser) {
    pool.held.push(loser);
    if (!loser.weDialed) return;
    for (const frame of loser.takeQueued()) reqres.sentOn(frame, core.place(loser.peerId, frame));
    loser.send(Uint8Array.of(KIND_CTL, CTL_RETIRE));
  }

  /** Whether this end sends to `peerId` on another link than `link`. */
  replaced(peerId, link) {
    const pool = this.pools.get(peerId);
    return !!pool && pool.links.length > 0 && pool.links[0] !== link;
  }

  /** A direct link to `peerId` has authenticated at this end, the second end to see it:
   *  the peer already routes over it. Stop writing the relayed links, keep reading them
   *  for what is still in flight, and ask the peer to close them, which it does behind
   *  the last record it sent on them. */
  retireRelayed(peerId) {
    const pool = this.pools.get(peerId);
    if (!pool || pool.direct === 0) return;
    for (const link of pool.links.slice(pool.direct)) {
      Router.unlist(pool, link);
      pool.held.push(link);
      link.send(Uint8Array.of(KIND_CTL, CTL_RETIRE));
    }
  }

  /** The latest `heardAt` or `arrivedAt` (ake.js) of the peer's links, all of them: an
   *  answer may come back on another than its request went out on (`sendOn`). */
  latest(peerId, when) {
    const pool = this.pools.get(peerId);
    return pool ? Math.max(...[...pool.links, ...pool.held].map((l) => l[when])) : -Infinity;
  }

  /** Take a link out of its peer's pool; removing the last one marks the peer down. */
  remove(link) {
    const pid = link.peerId;
    const pool = this.pools.get(pid);
    if (!pool) return;
    const h = pool.held.indexOf(link);
    if (h >= 0) { pool.held.splice(h, 1); return; }
    if (!Router.unlist(pool, link)) return;
    statusChanged();
    if (pool.links.length > 0) return;
    // The winner closed first: a held link is now the only way to the peer, so route it.
    if (pool.held.length > 0) {
      for (const l of pool.held.splice(0)) Router.list(pool, l);
      return;
    }
    this.pools.delete(pid);
    reqres.peerDown(pid);
  }
}

// ── the request/response layer ────────────────────────────────────────────────

/** A request frame's head: `[kind u8][corr u32][protoLen u8]`. */
const REQ_HEAD_LEN = 1 + 4 + 1;
/** Where a request's head holds the length of its protocol id. */
const REQ_PROTO_LEN_AT = REQ_HEAD_LEN - 1;
/** A response frame's head: `[kind u8][corr u32]`. */
const RES_HEAD_LEN = 1 + 4;

class ReqRes {
  constructor() {
    // By corr: {to, d, due, end}: the deferred that answers the app, when the request times
    // out, and when the call that made it does, past which nobody hears an answer.
    this.pending = new Map();
    // Random, so the answer to a request of this node's earlier run, which the peer sends on
    // the link it has now, matches none of this run's.
    this.nextCorr = 1 + Math.floor(Math.random() * 0xffffffff);
    // By peerId: the weight of its requests waiting on `link/deliver`; plus the total.
    this.delivering = new Map();
    this.deliveringWeight = 0;
    // By peerId, for a peer reached only through relays, and until what was held back for it
    // is answered: { bytes: the requests sent through here and not yet answered, waiting:
    // corrs held back, oldest first }.
    this.relayed = new Map();
  }

  /** Settle an outstanding request: `[1][payload]`, as parts the realm answers without
   *  joining them, or `[0]` when `payload` is null (peer down, or timed out). */
  finish(corr, payload) {
    const p = this.pending.get(corr);
    if (!p) return;
    this.pending.delete(corr);
    if (p.relayedBytes > 0) {
      const q = this.relayed.get(p.to);
      if (q) { q.bytes -= p.relayedBytes; this.pumpRelayed(p.to); }
    }
    p.d.resolve(payload === null ? Uint8Array.of(0) : [Uint8Array.of(1), payload]);
  }

  /** Whether `from` may put one more request of `weight` on `link/deliver` (core.js
   *  `deliveryWindow`). A peer already waiting must leave room for one max-size request
   *  from others and stops at an equal share, so no peer can starve another. */
  admits(from, weight) {
    const mine = this.delivering.get(from) || 0;
    if (mine === 0) return this.deliveringWeight + weight <= deliveryWindow;
    return this.deliveringWeight + weight <= deliveryWindow - maxRequestWeight
      && mine + weight <= deliveryWindow / this.delivering.size;
  }

  /** Count one of `from`'s requests onto the window, or off it with a negative `weight`. */
  hold(from, weight) {
    const mine = (this.delivering.get(from) || 0) + weight;
    if (mine > 0) this.delivering.set(from, mine);
    else this.delivering.delete(from);
    this.deliveringWeight += weight;
  }

  /** Send one request for an app. `d` is its deferred (null for noReply, corr 0). `proto`
   *  and `payload` are borrowed views, so the frame is built before any await.
   *  `requestTimeoutMs` bounds the wait for the peer, from when the request goes out, not
   *  the caller (§12.3); a frame no link accepted fails at once. */
  request(d, to, proto, payload, noReply) {
    const corr = noReply ? 0 : this.nextCorr++;
    // corr is a u32 on the wire; 0 is noReply's.
    if (this.nextCorr > 0xffffffff) this.nextCorr = 1;
    const frame = new Uint8Array(REQ_HEAD_LEN + proto.length + payload.length);
    frame[0] = noReply ? KIND_REQ | FLAG_NO_REPLY : KIND_REQ;
    writeU32BE(frame, 1, corr);
    frame[REQ_PROTO_LEN_AT] = proto.length;
    frame.set(proto, REQ_HEAD_LEN);
    frame.set(payload, REQ_HEAD_LEN + proto.length);
    if (noReply) { this.put(to, frame); return; }
    const p = { to, d, due: Infinity, end: now() + (HOST.deadlineMs ?? Infinity), relayedBytes: 0, held: null, link: null };
    this.pending.set(corr, p);
    if (!router.relayedOnly(to)) {
      this.dueBy(p, now() + requestTimeoutMs);
      this.put(to, frame);
      return;
    }
    // A relay may meter its splices, and whatever is handed to one waits there, past
    // recall, even once a direct link replaces it. So a peer reached only through relays
    // has one frame's worth of requests unanswered at a time, the rest held here, unsealed,
    // for that direct link or for the answers that free room.
    let q = this.relayed.get(to);
    if (!q) this.relayed.set(to, (q = { bytes: 0, waiting: new Fifo() }));
    p.held = frame;
    q.waiting.push(corr);
    this.pumpRelayed(to);
    if (p.held) this.dueBy(p, Infinity);
  }

  /** Time `p` out at `at`, or when its caller has gone if that is sooner. */
  dueBy(p, at) {
    if (requestTimeoutMs > 0) wakeBy(p.due = Math.min(p.end, at));
  }

  /** Send what a peer's window has room for: a frame's worth through a relay, and once a
   *  direct link routes, half of what that link queues, since all that was held could overflow
   *  it. A request may fill an empty window alone, however large. */
  pumpRelayed(to) {
    const q = this.relayed.get(to);
    if (!q) return;
    const room = router.relayedOnly(to) ? maxFrameBytes : maxOutboundQueueBytes / 2;
    while (q.waiting.size > 0) {
      const p = this.pending.get(q.waiting.at(0));
      if (!p) {
        q.waiting.shift();
        continue;
      }
      const frame = p.held;
      if (q.bytes > 0 && q.bytes + frame.length > room) break;
      q.waiting.shift();
      p.held = null;
      p.relayedBytes = frame.length;
      q.bytes += frame.length;
      this.dueBy(p, now() + requestTimeoutMs);
      this.put(to, frame);
    }
    if (q.waiting.size === 0 && q.bytes === 0) this.relayed.delete(to);
  }

  /** Hand a request frame to a link (`sentOn`). */
  put(to, frame) {
    // A routed peer takes it now, without the dial path's promise.
    const placed = to !== ownId && core.place(to, frame);
    if (placed) { this.sentOn(frame, placed); return; }
    core.sendFrame(to, frame).then((link) => this.sentOn(frame, link), () => this.sentOn(frame, null));
  }

  /** The link a request frame went out on, for `linkDown`. One no link took, or whose link
   *  closed rather than take it, fails its request at once. */
  sentOn(frame, link) {
    if (frame[0] !== KIND_REQ) return;
    const corr = readU32BE(frame, 1), p = this.pending.get(corr);
    if (!link || link.closed) this.finish(corr, null);
    else if (p) p.link = link;
  }

  /** A link left routing: its requests still waiting get no answer. */
  linkDown(link) {
    for (const [corr, p] of this.pending) {
      if (p.link === link) this.finish(corr, null);
    }
  }

  onFrame(from, frame, fromPubkey, link) {
    // An empty response (five bytes) is the shortest legal frame.
    if (frame.length < RES_HEAD_LEN) return;
    const kind = frame[0];
    const noReply = !!(kind & FLAG_NO_REPLY);
    const corr = readU32BE(frame, 1);
    if (kind & KIND_RES) {
      // res = [KIND_RES][corr u32][payload]
      const p = this.pending.get(corr);
      if (!p || p.to !== from) return; // only from the peer it went to
      this.finish(corr, frame.subarray(RES_HEAD_LEN));
      return;
    }
    if (frame.length < REQ_HEAD_LEN) return; // no room for the protocol-id length byte
    const idLen = frame[REQ_PROTO_LEN_AT];
    if (frame.length < REQ_HEAD_LEN + idLen) return;
    // A claim is at most 64 bytes (bundle.ts CLAIM_RE): a longer id reaches nobody.
    if (idLen > 64) { this.respond(corr, noReply, from, link, EMPTY); return; }
    const proto = frame.subarray(REQ_HEAD_LEN, REQ_HEAD_LEN + idLen);
    const payload = frame.subarray(REQ_HEAD_LEN + idLen);
    // Deliver to the host's claim routing, attributed to the authenticated sender. Not
    // awaited: the answer comes in another turn, and the closure keeps corr and sender.
    // Past the window, answer empty as for an unclaimed request.
    const weight = 1 + idLen + PK_LEN + payload.length + callWeight;
    if (!this.admits(from, weight)) { this.respond(corr, noReply, from, link, EMPTY); return; }
    const answer = netLinkDeliver(proto, fromPubkey, payload, noReply);
    this.hold(from, weight);
    // A seam rejection (deadline, budget) is no answer either: reply empty.
    const done = (bytes) => { this.hold(from, -weight); this.respond(corr, noReply, from, link, bytes); };
    answer.then(done, () => done(EMPTY));
  }

  /** Answer a delivered request to `from` on the link it came in on (Router `sendOn`),
   *  unless noReply. An answer too big for one record is sent back empty instead of leaving
   *  the caller waiting. */
  respond(corr, noReply, from, link, payload) {
    if (noReply) return;
    const fits = payload && RES_HEAD_LEN + payload.length <= maxFrameBytes - TAG_LEN;
    const body = fits ? payload : EMPTY;
    const frame = new Uint8Array(RES_HEAD_LEN + body.length);
    frame[0] = KIND_RES;
    writeU32BE(frame, 1, corr);
    frame.set(body, RES_HEAD_LEN);
    if (!router.sendOn(from, link, frame)) core.sendFrame(from, frame);
  }

  peerDown(peerId) {
    // First, so the failures below free no room to send into.
    this.relayed.delete(peerId);
    for (const [corr, p] of this.pending) {
      if (p.to === peerId) this.finish(corr, null);
    }
  }

  /** One wake (core.js `onWake`): fail timed-out requests, and answer when the next is due.
   *  A longer message coming in puts a deadline off, as it may be the answer, or ahead of
   *  it on the wire. What is held back behind a request the peer met with silence fails with
   *  it, rather than wait out that silence again, so its caller has time to try another. */
  onWake(t) {
    let next = Infinity;
    for (const [corr, p] of this.pending) {
      if (t >= p.due) p.due = Math.min(p.end, router.latest(p.to, "arrivedAt") + requestTimeoutMs);
      if (t < p.due) {
        next = Math.min(next, p.due);
        continue;
      }
      const q = this.relayed.get(p.to);
      if (q && t < p.end && t >= router.latest(p.to, "heardAt") + requestTimeoutMs) {
        while (q.waiting.size > 0) this.finish(q.waiting.shift(), null);
      }
      this.finish(corr, null);
    }
    return next;
  }
}
