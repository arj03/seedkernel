// `link` (§12.1): the socket driver, which owns links and listeners while protocol and peer
// state stay in the signed guest, and the handlers the link occupant reaches it through.
// Destinations are opaque, and events go to the current occupant (§12.10).

import { concatBytes, dec, enc, EMPTY, errMessage, Fifo, HOST_CALLER, readU32BE, u8, writeU32BE, type Parts } from "../host/util.js";
import {
  DEFAULT_MAX_RAW_LINKS,
  MAX_LINK_READ_BYTES,
  MAX_INBOUND_HOLD_BYTES,
  MAX_INBOUND_HOLD_SLICES,
  MAX_NODE_OUTBOUND_QUEUE_BYTES,
  MAX_NODE_OUTBOUND_QUEUE_SLICES,
  MAX_OUTBOUND_QUEUE_BYTES,
  MAX_OUTBOUND_QUEUE_SLICES,
  MAX_UDP_HELD_BYTES,
  MAX_UDP_SOCKETS,
  TCP_LINGER_MS,
  UDP_SOCKET_BUFFER_BYTES,
} from "./net-limits.js";
import { type LinkEvent } from "../host/domains.js";
import { groupEnd, readsWithin, type RawDatagrams } from "./datagrams.js";
import { type Arrival, type ChannelFactory, type ListenAddress, type RawLink } from "./socket-seam.js";
import type { ServiceHandlers } from "../host/guest-seam.js";
import { REALM_DISPOSED, type CausalClock } from "../host/realm-queue.js";
import { OpArgs } from "../host/op-frame.js";

/** Raw links (§12.1): bytes over an opaque host-assigned link id. The socket driver's
 *  half of the `link` service. */
export interface RawNet {
  /** Open an opaque destination; id 0 means no route (§12.1). */
  open(dest: string): { linkId: number; stream: boolean };
  /** Write whole bytes to a link, silently dropped if the link is gone, and answer what it
   *  still holds for the wire (0 for a link that is gone). Empty bytes only ask. */
  send(linkId: number, bytes: Uint8Array): number;
  /** Stop reading a link, or read it again. */
  pause(linkId: number, paused: boolean): void;
  /** Tear a link down; `graceful` flushes already-written bytes first. */
  close(linkId: number, graceful: boolean): void;
  /** Send the occupant a `turn` event once the loop has taken what else is ready. */
  turn(): void;
  /** A datagram socket on `port`, or on one the OS picks for 0, for the occupant's UDP paths
   *  (§12.7); its reads arrive as `datagrams` events. */
  udpBind(port: number): Promise<DatagramSocket>;
  /** A turn's datagrams, by socket: `([socket u32][len u32]([host][port u16][len u16]
   *  [bytes])*)*`, the host an address as the reads spell it or a name (datagrams.ts
   *  `forEachDatagram`); one that fails is lost. */
  udpSend(batch: Uint8Array): void;
  udpClose(id: number): void;
}

/** A bound socket: socket 0 when refused or failed. `addresses` are every address this
 *  machine's sockets are reached at, `\n`-separated; which are candidates is the
 *  occupant's. */
export interface DatagramSocket { id: number; port: number; addresses: string }

/** The `link` backend: the driver's raw links plus the shell's claim routing. */
export interface LinkBackend extends RawNet {
  /** Route one request the occupant decoded from its links to the claim's realm, called
   *  with `[attribution 32][payload ...]` (§12.10). An unreachable claim and a failed
   *  handler both answer empty. It enters another realm, so the caller must not wait on it
   *  in the same turn; the answer resumes the caller, the link occupant, as a new turn
   *  (`ownTurns`, engine-realm.ts). */
  deliver(claim: string, framed: Uint8Array, deadlineMs?: number, causalClock?: CausalClock, noReply?: boolean): Promise<Uint8Array>;
  /** The occupant's word on its own standing, in its own format, told each time it
   *  changes; the host passes it to the embedder unread. */
  status(status: Uint8Array): void;
}

/** The `link` handlers: raw bytes over an opaque link id (§12.1); inbound bytes arrive as
 *  `linkBytes` events. */
export function linkService(net: LinkBackend): ServiceHandlers<"link"> {
  return {
    // -> [link u32][stream u8], link 0 for no route.
    "link/open": (payload) => {
      const link = net.open(dec.decode(payload));
      return new OpArgs().u32(link.linkId).u8(link.stream ? 1 : 0).build();
    },
    // -> [backlog u32], what the link still holds for the wire; empty bytes only ask.
    "link/send": (payload) => {
      const out = new Uint8Array(4);
      writeU32BE(out, 0, net.send(readU32BE(payload, 0), payload.subarray(4)));
      return out;
    },
    // [link u32][paused u8]: while paused, none of the link's reads reach the occupant.
    "link/pause": (payload) => {
      net.pause(readU32BE(payload, 0), payload[4] === 1);
      return EMPTY;
    },
    "link/close": (payload) => {
      net.close(readU32BE(payload, 0), payload[4] === 1);
      return EMPTY;
    },
    // [claimLen u8, high bit set when the sender wants no reply][claim][attribution 32]
    // [payload ...] (§12.10). Everything after the claim is already the realm argument, so
    // it is passed on as a view.
    "link/deliver": (payload, budget) => {
      const attrAt = 1 + (payload[0] & 0x7f);
      return net.deliver(dec.decode(payload.subarray(1, attrAt)), payload.subarray(attrAt), budget.remainingMs, budget.causalClock,
        (payload[0] & 0x80) !== 0);
    },
    // The occupant's standing, in its own format, for the embedder.
    "link/status": (payload) => {
      net.status(payload.slice());
      return EMPTY;
    },
    // -> (empty), and a `turn` event on a later turn of the host's loop.
    "link/turn": () => {
      net.turn();
      return EMPTY;
    },
    // [port u16]? -> [socket u32][port u16][addresses utf8], socket 0 for none. No port, or
    // 0, is one the OS picks.
    "link/udpBind": (payload) => net.udpBind(payload.length >= 2 ? (payload[0] << 8) | payload[1] : 0)
      .then((s) => new OpArgs().u32(s.id).u16(s.port).bytes(enc.encode(s.addresses)).build()),
    "link/udpSend": (payload) => {
      net.udpSend(payload);
      return EMPTY;
    },
    "link/udpClose": (payload) => {
      net.udpClose(readU32BE(payload, 0));
      return EMPTY;
    },
  };
}

/** Link id 0 means no route; its `stream` bit is ignored. */
const NO_ROUTE = { linkId: 0, stream: false } as const;

const NO_SOCKET: DatagramSocket = { id: 0, port: 0, addresses: "" };

const ev = (name: LinkEvent) => new OpArgs(name);

/** Active transport entrypoint, called with the whole realm argument
 *  `[kind u8][caller 32][body ...]`; `null` means no occupant is bound. */
export type TransportCall = (input: Parts) => Promise<Uint8Array> | null;

export interface TransportHostOptions {
  /** Live raw links this driver holds at once (default `DEFAULT_MAX_RAW_LINKS`). Bounds the
   *  host's own table; never shipped to the guest. */
  maxRawLinks?: number;
  /** The socket seam, which alone decides what a destination means. A factory with no
   *  `connect` is accept-only, and `link/open` answers "no route". */
  channels?: ChannelFactory;
  /** The listeners to bind, each labelled for the occupant. */
  listen?: readonly ListenAddress[];
  /** The platform's datagram sockets, lent to the occupant for its UDP paths (§12.7).
   *  Omitted means none: `link/udpBind` answers socket 0. */
  datagrams?: RawDatagrams;
  /** One link went down, with the occupant's reason (for the shipped transport, a word
   *  from ake.js `REASON_*`; empty when it gave none). Observation only. No shell uses it;
   *  tests/transport-link.test.mjs checks reasons through it, and an embedder can use it
   *  to observe link loss. */
  onLinkClosed?: (linkId: number, reason: string) => void;
  /** Silence the link-down diagnostic, for a node whose churn is normal (a relay) or a
   *  test. Teardowns still reach `onLinkClosed`. */
  suppressLinkLog?: boolean;
}

/** One link's outbound accounting (§12.6) across adapter buffering and the socket backlog,
 *  and the driver's table entry for it. What the adapter still holds is charged; the
 *  queue of write sizes turns that byte total back into a count of writes. */
class LinkOutboundOwner {
  /** Admitted write sizes in send order, so a drained prefix is released without waiting
   *  for the whole backlog to empty (the node-wide write count is shared). */
  private readonly queued = new Fifo<number>();
  private charged = 0; // === sum(queued)
  private closed = false;
  /** The link's reads, wired by `register`: the occupant's `link/pause`, the release of the
   *  reads held for it when it goes, and what waits for the read in the realm, if there is
   *  one, to be done. */
  pause: (paused: boolean) => void = () => {};
  dropReads: () => void = () => {};
  afterRead: (fn: () => void) => void = (fn) => fn();

  constructor(
    readonly channel: RawLink,
    private readonly reserveParent: (bytes: number) => boolean,
    private readonly releaseParent: (bytes: number, slices: number) => void,
  ) {}

  /** How much of the node's outbound allowance it holds, by bytes or by writes. */
  get share(): number {
    return Math.max(this.charged / MAX_NODE_OUTBOUND_QUEUE_BYTES, this.queued.size / MAX_NODE_OUTBOUND_QUEUE_SLICES);
  }

  /** Release what the platform drained since the last check: the adapter's backlog, where
   *  no `buffered` means nothing is retained past `send`. Links are ordered, so the backlog
   *  is a suffix of what was admitted; a partly drained head stays charged. */
  private settle(): void {
    const now = this.channel.buffered?.() ?? 0;
    let n = 0, bytes = 0;
    while (n < this.queued.size && this.charged - bytes - this.queued.at(n) >= now) {
      bytes += this.queued.at(n++);
    }
    if (n === 0) return;
    this.queued.drop(n);
    this.charged -= bytes;
    this.releaseParent(bytes, n);
  }

  /** Admit one write, and answer what the link still holds for the wire, this write
   *  included. An empty write sends nothing and only asks. */
  send(bytes: Uint8Array): number {
    this.settle();
    if (bytes.length === 0) return this.charged;
    if (this.queued.size >= MAX_OUTBOUND_QUEUE_SLICES
      || bytes.length > MAX_OUTBOUND_QUEUE_BYTES - this.charged
      || !this.reserveParent(bytes.length)) {
      throw new Error("socket: outbound queue limit exceeded");
    }
    this.charged += bytes.length;
    this.queued.push(bytes.length);
    try { this.channel.send(bytes); }
    catch (err) { this.releaseAll(); throw err; }
    this.settle();
    return this.charged;
  }

  /** Reconcile platform progress before the node-wide parent admits another write. */
  reconcile(): void { this.settle(); }

  releaseAll(): void {
    if (this.closed) return;
    this.closed = true;
    this.releaseParent(this.charged, this.queued.size);
    this.queued.clear();
    this.charged = 0;
  }
}

/** One occupant's datagram sockets. A socket's reads wait in `reads`, at most
 *  MAX_UDP_HELD_BYTES together (`held`), for the one `datagrams` event in the realm at a
 *  time (`busy`). A bind or event that finishes after its occupant has gone finds another
 *  session in place and touches nothing. */
interface UdpSession {
  sockets: Set<number>;
  reads: Fifo<{ args: OpArgs; bytes: number }>;
  held: number;
  busy: boolean;
}

const newUdpSession = (): UdpSession => ({ sockets: new Set(), reads: new Fifo(), held: 0, busy: false });

/** The host side of the node's network: sockets and listeners. No app reaches it.
 *
 *  A transport replacement carries no links over: listeners survive, but links depend on
 *  the outgoing guest's session keys (§12.6.1), so peers reconnect (§12.10). */
export class TransportHost {
  /** The listeners as bound: each requested address with the port the platform gave it. */
  listening: readonly ListenAddress[] = [];

  private readonly opts: TransportHostOptions;
  /** Every live link, by the id the occupant names it with. */
  private readonly links = new Map<number, LinkOutboundOwner>;
  /** Links the occupant closed gracefully, each with its backstop: one stays in `links`,
   *  reading nothing, until its channel reports it gone. */
  private readonly ending = new Map<LinkOutboundOwner, ReturnType<typeof setTimeout>>();
  /** The id each live channel is registered under, for an arrival's `via`. */
  private readonly idOf = new WeakMap<RawLink, number>();
  private nextLinkId = 1;
  private call: TransportCall | null = null;
  private closed = false;
  // One realm sits behind every link, so the inbound allowance is driver-wide: the read
  // in flight per link plus anything held for adapters that cannot pause.
  private inboundReadSlices = 0;
  private inboundReadBytes = 0;
  /** Pausable links that finished a read while the inbound budget was spent: each reads
   *  again, oldest first, once there is room. A link leaves when it closes (`channelClosed`). */
  private readonly starved = new Map<LinkOutboundOwner, () => void>();
  private outboundSlices = 0;
  private outboundBytes = 0;
  /** The occupant's datagram sockets and their reads, replaced whole when it goes (`reset`). */
  private udp = newUdpSession();
  /** Binds in flight, which count toward MAX_UDP_SOCKETS. */
  private binding = 0;
  private readsDue = false;
  /** The ports the `udp` listeners took for the current occupant, in `listen` order. */
  private udpListening: Promise<number[]> = Promise.resolve([]);

  constructor(opts: TransportHostOptions) {
    // A datagram socket binds every address.
    const bad = opts.listen?.find((a) => a.udp && a.host !== "0.0.0.0" && a.host !== "::");
    if (bad) throw new Error(`link: udp listener ${bad.label} binds every address, so its host must be 0.0.0.0 or ::`);
    this.opts = opts;
  }

  available(): boolean { return !this.closed && this.call !== null; }

  /** Bind a new occupant. The previous occupant's links are closed first, while nothing
   *  is bound, so no `linkClosed` reaches a realm on its way out. */
  activate(call: TransportCall): void {
    this.release();
    this.call = call;
    this.udpListening = this.bindUdpListeners();
  }

  /** Each `udp` listener's socket: one of the occupant's own (`bind`), so it goes with the
   *  occupant, named to it by label in a `listening` event. The ports bound, 0 for none. */
  private async bindUdpListeners(): Promise<number[]> {
    const ports: number[] = [];
    for (const a of this.opts.listen ?? []) {
      if (!a.udp) continue;
      const s = await this.bind(a.port);
      if (s.id !== 0) this.tell(ev("listening").u32(s.id).text(a.label));
      ports.push(s.port);
    }
    return ports;
  }

  release(): void {
    if (!this.call) return;
    this.call = null;
    this.reset();
  }

  /** Charge one read to the inbound budget; past it, only a `forced` one is charged. */
  private reserveInboundRead(length: number, forced: boolean): boolean {
    if (!forced && (this.inboundReadSlices >= MAX_INBOUND_HOLD_SLICES
      || length > MAX_INBOUND_HOLD_BYTES - this.inboundReadBytes)) return false;
    this.inboundReadSlices++;
    this.inboundReadBytes += length;
    return true;
  }

  private inboundSpent(): boolean {
    return this.inboundReadSlices >= MAX_INBOUND_HOLD_SLICES || this.inboundReadBytes >= MAX_INBOUND_HOLD_BYTES;
  }

  private releaseInboundRead(length: number): void {
    this.inboundReadSlices--;
    this.inboundReadBytes -= length;
    for (const [link, resume] of this.starved) {
      if (this.inboundSpent()) break;
      this.starved.delete(link);
      resume();
    }
  }

  private outboundFits(length: number): boolean {
    return this.outboundSlices < MAX_NODE_OUTBOUND_QUEUE_SLICES
      && length <= MAX_NODE_OUTBOUND_QUEUE_BYTES - this.outboundBytes;
  }

  /** Charge one write to the node's outbound allowance. Past it the link holding the most
   *  goes, as a QUIC connection does in quic.c's heap, so peers that stop reading lose their
   *  own links and never one holding less; `writer` is refused once none holds more. */
  private reserveOutbound(length: number, writer: LinkOutboundOwner): boolean {
    if (!this.outboundFits(length)) {
      // Pull-based adapters report drain only when asked. Sweep the other links only on a
      // refusal, so a write never walks the whole table.
      for (const owner of this.links.values()) owner.reconcile();
    }
    while (!this.outboundFits(length)) {
      let most: [number, LinkOutboundOwner] | undefined;
      for (const entry of this.links) {
        if (entry[1].share > (most ? most[1] : writer).share) most = entry;
      }
      if (!most) return false;
      this.dropLink(...most);
    }
    this.outboundSlices++;
    this.outboundBytes += length;
    return true;
  }

  private releaseOutbound(bytes: number, slices: number): void {
    this.outboundBytes -= bytes;
    this.outboundSlices -= slices;
  }

  /** Close every live link, keeping the listeners and the binding. The occupant, if still
   *  bound, hears one `linkClosed` per link. */
  reset(): void {
    // Through the normal close path, over a copy since it deletes as it goes. Clearing the
    // table first would make `channelClosed` skip notifying the occupant.
    for (const [linkId, link] of [...this.links]) this.dropLink(linkId, link);
    this.starved.clear();
    // Sockets are the occupant's paths, session state as its links are.
    for (const id of this.udp.sockets) this.opts.datagrams?.close(id);
    this.udp = newUdpSession();
  }

  /** Every hard close the driver makes; only the occupant's `link/close` may be graceful. */
  private dropLink(linkId: number, link: LinkOutboundOwner): void {
    link.channel.close(false);
    this.channelClosed(linkId, link);
  }

  /** The port the first listener labelled `label` bound, or 0 for none. */
  portOf(label: string): number {
    return this.listening.find((a) => a.label === label)?.port ?? 0;
  }

  // ── reaching the transport ──────────────────────────────────────────────────
  // `OpArgs` (host/op-frame.ts) encodes the raw-link event ABI (§12.2).

  /** Call the transport. The realm serializes invocations, so one link's bytes arrive in
   *  order. */
  private toTransport(event: OpArgs | Parts): Promise<Uint8Array> | null {
    if (this.closed || !this.call) return null;
    return this.call(event instanceof OpArgs ? event.split(HOST_CALLER) : event);
  }

  /** Log a rejected op, except a realm disposed by this driver's own teardown. */
  private reportOpError(op: string, err: unknown): void {
    if (errMessage(err) === REALM_DISPOSED) return;
    console.error(`[transport] error in ${op}: ${String(err)}`);
  }

  /** `toTransport` for an op whose answer nobody is waiting on. */
  private tell(args: OpArgs): void {
    const r = this.toTransport(args);
    if (r) void r.catch((err: unknown) => this.reportOpError(args.op, err));
  }

  /** The raw links of the `link` service; the shell adds `deliver` (§12.10). */
  rawNet(): RawNet {
    const bound = () => this.call !== null;
    return {
      open: (dest) => {
        if (!bound()) return NO_ROUTE;
        const channel = this.opts.channels?.connect?.(dest) ?? null;
        if (!channel) return NO_ROUTE;
        // A full link table also means "no route".
        const linkId = this.register(channel);
        if (linkId === 0) return NO_ROUTE;
        return { linkId, stream: channel.stream === true };
      },
      send: (linkId, bytes) => {
        if (!bound()) return 0;
        const link = this.links.get(linkId);
        if (!link || this.ending.has(link)) return 0;
        try { return link.send(bytes); }
        catch {
          // A throwing backend may already have written part of the bytes (an RTC write
          // split into chunks), and continuing would break the framing.
          this.dropLink(linkId, link);
          return 0;
        }
      },
      pause: (linkId, paused) => {
        if (bound()) this.links.get(linkId)?.pause(paused);
      },
      close: (linkId, graceful) => {
        if (!bound()) return;
        const link = this.links.get(linkId);
        if (!link || this.ending.has(link)) return;
        link.channel.close(graceful);
        if (graceful) {
          // The socket lingers while what is queued flushes, so the link keeps its place
          // under `maxRawLinks`, and the occupant hears `linkClosed`, once its channel says
          // it is gone: an occupant that freed its own caps sooner would let a peer that never
          // closes its side hold sockets past them. The platform bounds the linger; the
          // backstop is for a channel that never says.
          this.ending.set(link, setTimeout(() => this.dropLink(linkId, link), 2 * TCP_LINGER_MS));
          return;
        }
        // A hard local close fires no onClose, so the driver raises the event itself on a
        // later turn; a racing callback is a no-op.
        queueMicrotask(() => this.channelClosed(linkId, link));
      },
      turn: () => { setTimeout(() => this.tell(ev("turn")), 0); },
      udpBind: (port) => (bound() ? this.bind(port) : Promise.resolve(NO_SOCKET)),
      udpSend: (batch) => {
        const raw = this.opts.datagrams;
        if (!bound() || !raw) return;
        // The platform takes the batch whole, so its socket groups are checked here: each
        // within it, and from a socket this occupant holds; one that is not is left out. The
        // platform checks the datagrams inside a group.
        let kept: Uint8Array[] | null = null;
        for (let at = 0; at < batch.length;) {
          const end = groupEnd(batch, at);
          if (end > batch.length) throw new Error("link/udpSend: a socket's group runs past the batch");
          if (this.udp.sockets.has(readU32BE(batch, at))) kept?.push(batch.subarray(at, end));
          else kept ??= [batch.subarray(0, at)];
          at = end;
        }
        raw.send(kept ? concatBytes(kept) : batch);
      },
      udpClose: (id) => {
        if (this.udp.sockets.delete(id)) this.opts.datagrams?.close(id);
      },
    };
  }

  // ── datagrams ───────────────────────────────────────────────────────────────
  // The host reads no datagram and keeps no path (§12.7): it bounds what the occupant holds,
  // its sockets and what they read while it is busy.

  /** A socket on `port`, or one the OS picks for 0; socket 0 when the platform has none,
   *  the cap is reached or the bind failed. */
  private async bind(port: number): Promise<DatagramSocket> {
    const raw = this.opts.datagrams;
    const udp = this.udp;
    if (!raw || udp.sockets.size + this.binding >= MAX_UDP_SOCKETS) return NO_SOCKET;
    this.binding++;
    try {
      let id = 0;
      const b = await raw.bind((batch) => {
        if (id !== 0) this.heard(id, u8(batch));
      }, UDP_SOCKET_BUFFER_BYTES, MAX_UDP_HELD_BYTES, port);
      if (udp !== this.udp) { raw.close(b.id); return NO_SOCKET; }
      id = b.id;
      udp.sockets.add(id);
      return { id, port: b.port, addresses: raw.addresses() };
    } catch {
      return NO_SOCKET;
    } finally {
      this.binding--;
    }
  }

  /** A socket's read, for the next event. Past what the host holds it is dropped, as a full
   *  socket buffer drops one. A platform that held more than one event carries (native's
   *  reader, while the loop was busy) is cut between datagrams, so no event is past
   *  MAX_LINK_READ_BYTES: the occupant reads one whole (quic.js). */
  private heard(id: number, batch: Uint8Array): void {
    const udp = this.udp;
    if (!udp.sockets.has(id) || batch.length > MAX_UDP_HELD_BYTES - udp.held) return;
    udp.held += batch.length;
    for (let at = 0; at < batch.length;) {
      const end = readsWithin(batch, at, MAX_LINK_READ_BYTES);
      let last = udp.reads.size > 0 ? udp.reads.at(udp.reads.size - 1) : undefined;
      if (!last || last.bytes + end - at > MAX_LINK_READ_BYTES) {
        last = { args: ev("datagrams"), bytes: 0 };
        udp.reads.push(last);
      }
      last.args.u32(id).blob(batch.subarray(at, end));
      last.bytes += end - at;
      at = end;
    }
    this.pumpReads();
  }

  /** The next event, once the last has been read, on a later turn. */
  private pumpReads(): void {
    if (this.udp.busy || this.readsDue || this.udp.reads.size === 0) return;
    this.readsDue = true;
    // On a later microtask, so the reads that arrive in one platform callback go together.
    queueMicrotask(() => {
      this.readsDue = false;
      const udp = this.udp;
      const next = udp.reads.shift();
      if (!next || udp.busy) return;
      // On a session since replaced this only updates what nothing reads any more.
      const done = () => {
        udp.busy = false;
        udp.held -= next.bytes;
        this.pumpReads();
      };
      const r = this.toTransport(next.args);
      if (!r) { done(); return; }
      udp.busy = true;
      void r.then(done, (err: unknown) => { this.reportOpError("datagrams", err); done(); });
    });
  }

  // ── channels ────────────────────────────────────────────────────────────────

  /** Assign a link id to a channel and wire its events to the transport. Returns 0 at
   *  `maxRawLinks`, after closing the channel so no descriptor leaks. */
  private register(channel: RawLink): number {
    if (this.links.size >= (this.opts.maxRawLinks ?? DEFAULT_MAX_RAW_LINKS)) {
      channel.close(false);
      return 0;
    }
    const linkId = this.nextLinkId++;
    const link: LinkOutboundOwner = new LinkOutboundOwner(
      channel,
      (bytes) => this.reserveOutbound(bytes, link),
      (bytes, slices) => this.releaseOutbound(bytes, slices),
    );
    this.links.set(linkId, link);
    this.idOf.set(channel, linkId);
    // One read per link in the realm at a time. An adapter with `resume` reads again only
    // when resumed; otherwise reads are held here. Every read reserves the driver-wide budget
    // first.
    // Width of the read in the realm, or -1 for none (an empty read is still in flight).
    let activeBytes = -1;
    // The occupant paused the link: no read reaches it until it resumes.
    let paused = false;
    const held = new Fifo<Uint8Array>();
    // A `linkBytes` event up to its read, `[kind][caller][op][link u32][len u32]`, framed once:
    // only the length changes, and one read per link is in the realm at a time.
    const readHead = ev("linkBytes").u32(linkId).u32(0).build(HOST_CALLER);

    const dropHeld = () => {
      for (let i = 0; i < held.size; i++) this.releaseInboundRead(held.at(i).length);
      held.clear();
    };
    const releaseActive = () => {
      if (activeBytes < 0) return;
      this.releaseInboundRead(activeBytes);
      activeBytes = -1;
    };
    // Every teardown ends in `channelClosed`, which gives the held reads back, and tells the
    // occupant once it has decoded the read it has.
    link.dropReads = dropHeld;
    let onRead: (() => void) | undefined;
    link.afterRead = (fn) => {
      // With nothing bound there is nobody to decode it, nor to be told after.
      if (activeBytes < 0 || !this.call) fn();
      else onRead = fn;
    };
    /** Registered and not closing: a link the occupant closed reads nothing more. */
    const live = () => this.links.get(linkId) === link && !this.ending.has(link);
    const resume = () => {
      if (!paused && live()) channel.resume?.();
    };
    /** A read finished: drain what was held, oldest first, then read again, a resumable
     *  socket once the inbound budget has room. A loop, because with nothing bound a read
     *  finishes synchronously and recursion would grow the stack per read. */
    const releaseRead = () => {
      releaseActive();
      onRead?.();
      for (;;) {
        if (!live()) { dropHeld(); return; }
        if (paused) return;
        const next = held.shift();
        if (!next) break;
        if (!dispatchRead(next)) return; // in flight: its settle re-enters here
        releaseActive(); // nothing bound, or a synchronous failure
      }
      if (channel.resume && this.inboundSpent()) this.starved.set(link, resume);
      else resume();
    };
    // While paused, no read finishing resumes the socket. A read the platform had already
    // allowed still arrives, and waits here for the occupant's resume.
    link.pause = (on) => {
      paused = on;
      if (!on && activeBytes < 0) releaseRead();
    };
    /** Hand one read to the realm. True when it finished synchronously (nothing bound);
     *  false when in flight. */
    const dispatchRead = (bytes: Uint8Array): boolean => {
      activeBytes = bytes.length;
      return enterRead(bytes);
    };
    /** The read's event, and while the occupant answers `[1]`, it has more of the read to
     *  decode, another with no bytes, once the loop has taken what else is ready. */
    const enterRead = (bytes: Uint8Array): boolean => {
      let result: Promise<Uint8Array> | null;
      writeU32BE(readHead, readHead.length - 4, bytes.length);
      try { result = this.toTransport([readHead, bytes]); }
      catch (err) { this.reportOpError("linkBytes", err); return true; }
      if (!result) return true;
      void result.then((r) => {
        if (r[0] === 1) setTimeout(() => { if (enterRead(EMPTY)) releaseRead(); }, 0);
        else releaseRead();
      }, (err: unknown) => { this.reportOpError("linkBytes", err); releaseRead(); });
      return false;
    };

    channel.onData((bytes) => {
      if (!live()) return;
      // Only a platform-framed message can be this large; refuse it before it is copied.
      if (bytes.length > MAX_LINK_READ_BYTES) { this.dropLink(linkId, link); return; }
      // A resumable socket reads nothing more until it is resumed, so past the budget it
      // waits for room (`releaseRead`) instead of failing.
      if (!this.reserveInboundRead(bytes.length, channel.resume !== undefined)) { this.dropLink(linkId, link); return; }
      if (activeBytes < 0 && !paused) {
        if (dispatchRead(bytes)) releaseRead();
        return;
      }
      // A custom RawLink may reuse its callback buffer, so a held read owns its bytes.
      held.push(new Uint8Array(bytes));
    });
    channel.onClose(() => this.channelClosed(linkId, link));
    return linkId;
  }

  /** Print a link-down reason with the socket's unauthenticated remote address, the only
   *  thing the driver knows about the other end. */
  private logLinkDown(linkId: number, channel: RawLink, reason: string): void {
    if (this.opts.suppressLinkLog) return;
    const from = channel.remoteAddr ? ` from ${channel.remoteAddr}` : "";
    console.error(`[transport] link ${linkId}${from} down: ${reason}`);
  }

  /** A channel became unusable: drop it, tell the occupant, and report its answer,
   *  `[severity u8][reason utf8]`. The driver prints reasons above severity 0 and never
   *  reads the words; an absent answer is an empty reason at severity 0. */
  private channelClosed(linkId: number, link: LinkOutboundOwner): void {
    if (this.links.get(linkId) !== link) return;
    this.links.delete(linkId);
    clearTimeout(this.ending.get(link));
    this.ending.delete(link);
    link.releaseAll();
    link.dropReads();
    this.starved.delete(link);
    const report = (ret: Uint8Array) => {
      const reason = dec.decode(ret.subarray(1));
      if (ret.length > 0 && ret[0] > 0) this.logLinkDown(linkId, link.channel, reason);
      try { this.opts.onLinkClosed?.(linkId, reason); }
      catch { /* a platform callback cannot corrupt this driver's link table */ }
    };
    link.afterRead(() => {
      const r = this.toTransport(ev("linkClosed").u32(linkId));
      if (!r) { report(EMPTY); return; }
      void r.then(
        report,
        (err: unknown) => { report(EMPTY); this.reportOpError("linkClosed", err); },
      );
    });
  }

  /** Announce a link the host hands over: an accepted socket, or one that arrived through
   *  another link (a WebRTC data channel, whose negotiation link is `via`; 0 when there is
   *  none or it is gone). */
  private announce(linkId: number, channel: RawLink, arrival?: Arrival): void {
    const via = arrival?.via ? this.idOf.get(arrival.via) ?? 0 : 0;
    this.tell(ev("linkOpen")
      .u32(linkId)
      .u8(channel.stream ? 1 : 0)
      .text(arrival?.listener ?? "")
      .u32(via && this.links.has(via) ? via : 0)
      .text(channel.remoteAddr ?? ""));
  }

  /** Bind the stream listeners (if any) through the channel factory, and take its accept
   *  sink; the `udp` ones are the occupant's (`bindUdpListeners`). A listener that cannot
   *  bind fails the start. */
  async start(): Promise<void> {
    const addrs = this.opts.listen ?? [];
    const udpPorts = await this.udpListening;
    const failed = addrs.filter((a) => a.udp).find((_, i) => !udpPorts[i]);
    if (failed) throw new Error(`link: cannot bind udp listener ${failed.label} on port ${failed.port}`);
    const ports = !this.opts.channels ? [] : await this.opts.channels.listen(
      addrs.filter((a) => !a.udp),
      (channel, arrival) => {
        if (!this.available()) {
          channel.close(false);
          return;
        }
        const linkId = this.register(channel);
        // Refused without telling the occupant, like every pre-auth refusal.
        if (linkId === 0) return;
        this.announce(linkId, channel, arrival);
      },
    );
    let s = 0, u = 0;
    this.listening = addrs.map((a) => ({ ...a, port: (a.udp ? udpPorts[u++] : ports[s++]) ?? 0 }));
  }

  /** Tear the driver down without the occupant's cooperation, which a wedged occupant
   *  could not give. */
  close(): void {
    if (this.closed) return;
    // First, so the closes below send no `linkClosed` into a dying realm.
    this.closed = true;
    this.call = null;
    this.reset();
    this.opts.channels?.close();
  }
}
