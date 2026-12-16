// Raw socket ABI (§12.1). Framing, routing and every peer-level decision belong to the
// transport bundle.

export interface RawLink {
  send(bytes: Uint8Array): void;
  /** One message, or an arbitrary slice when `stream` is true. */
  onData(cb: (bytes: Uint8Array) => void): void;
  /** Allow the next read. An adapter that has it delivers its first read at once and each
   *  later one only after a call. Optional: for an adapter without platform backpressure,
   *  which delivers whatever arrives, TransportHost holds reads itself. Never throws, on a
   *  closed link too. */
  resume?(): void;
  onClose(cb: () => void): void;
  /** `graceful` permits flushing queued writes, and fires `onClose` once the link is gone;
   *  TransportHost counts the link until then. A hard close never fires it. Reads may still
   *  arrive until `onClose`; a consumer that closed the link ignores them. Never throws, on
   *  a link already closed or gone too. */
  close(graceful?: boolean): void;
  /** Bytes awaiting transmission, drained in send order. This is how
   *  `LinkOutboundOwner` learns what has drained; omit it only when nothing is retained
   *  past `send`. A whole number of bytes, and never throws. */
  buffered?(): number;
  /** Unauthenticated key for per-source limits; never a peer identity. */
  readonly remoteAddr?: string;
  /** Whether `onData` delivers arbitrary byte-stream slices. */
  readonly stream?: boolean;
}

/** Metadata for a platform-opened link. Guest-opened links have none. */
export interface Arrival {
  /** The label of the listener that accepted it, passed to the occupant as is. */
  readonly listener?: string;
  /** The link this one arrived through (a data channel's negotiation link). */
  readonly via?: RawLink;
}

/** Where a listener binds; port 0 lets the OS pick. The label reaches the occupant with
 *  every accepted link, so the transport decides which codec a listener speaks. A `udp`
 *  listener accepts nothing: it is one datagram socket the occupant reads, named to it by
 *  label in a `listening` event (services/link.ts). */
export interface ListenAddress {
  label: string;
  host: string;
  port: number;
  udp?: boolean;
}

export interface ChannelFactory {
  connect?(dest: string): RawLink | null;
  /** Bind what this factory can and hand every platform-opened link to `onAccept`.
   *  Returns each address's bound port in order, 0 for one it does not bind. */
  listen(
    addrs: readonly ListenAddress[],
    onAccept: (channel: RawLink, arrival?: Arrival) => void,
  ): Promise<number[]>;
  /** Stop the listeners. TransportHost closes open channels. */
  close(): void;
}

/** Local sockets only this user can reach, by path: the control endpoint's (§12.8). */
export interface LocalChannels {
  /** Listen at `path`, replacing a stale socket; throws if a live one is there. */
  listenLocal(path: string, onAccept: (link: RawLink) => void): Promise<void>;
  connectLocal(path: string): RawLink;
}

/** Several factories as one: a destination goes to the first that routes it; every
 *  factory gets the addresses and the accept sink. */
export function combineChannels(...factories: ChannelFactory[]): ChannelFactory {
  return {
    connect(dest) {
      for (const f of factories) {
        const link = f.connect?.(dest) ?? null;
        if (link) return link;
      }
      return null;
    },
    async listen(addrs, onAccept) {
      const bound = await Promise.all(factories.map((f) => f.listen(addrs, onAccept)));
      return addrs.map((_, i) => bound.reduce((port, b) => port || (b[i] ?? 0), 0));
    },
    close() { for (const f of factories) f.close(); },
  };
}
