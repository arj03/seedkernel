// A platform's raw datagram sockets (host/abi.ts `PlatformUdp`), which the host lends the
// link occupant (§12.7, services/link.ts). Raw primitives only: what a path is, which
// addresses are candidates and how a stream gets across are the transport's (udp.js).
import { readU32BE } from "../host/util.js";

/** A platform's datagram sockets. */
export interface RawDatagrams {
  /** A socket on `port`, or on one the OS picks for 0, dual-stack where the machine has
   *  IPv6, asking for kernel receive and send buffers of `bufferBytes`; a kernel that grants
   *  less is no failure. What it reads arrives at `deliver` in batches of
   *  `[n u8][ip n][port u16][len u16][bytes]`, n 4 for IPv4 and 16 for IPv6. A platform that
   *  reads off its event loop holds what it has read for `deliver` within `heldBytes`, for
   *  all its sockets together, dropping a datagram past it; one that reads on the loop
   *  delivers at once and holds nothing. */
  bind(deliver: (batch: Uint8Array | ArrayBuffer) => void, bufferBytes: number, heldBytes: number, port: number):
    { id: number; port: number } | Promise<{ id: number; port: number }>;
  /** A turn's datagrams, as `link/udpSend` carries them (datagrams-node.ts `forEachDatagram`): each socket's
   *  group within the batch and from a socket the sender holds, the datagrams inside it for
   *  the platform to check. A failure is a lost one. A name rather than an address resolves
   *  to IPv4. */
  send(batch: Uint8Array): void;
  close(id: number): void;
  /** Every address this machine's sockets are reached at, `\n`-separated. */
  addresses(): string;
}

/** Where each socket's group of a send batch, `([socket u32][len u32][datagrams])*`, ends:
 *  past the batch when it runs off its end. */
export function groupEnd(batch: Uint8Array, at: number): number {
  return at + 8 > batch.length ? Infinity : at + 8 + readU32BE(batch, at + 4);
}

/** Where the read batch's datagrams from `at` end, taking as many whole ones as fit in
 *  `max` bytes and at least one. A read datagram is `[n u8][ip n][port u16][len u16][bytes]`. */
export function readsWithin(batch: Uint8Array, at: number, max: number): number {
  // The platform's batch is whole datagrams, so a rest that fits is all of them, unwalked.
  if (batch.length - at <= max) return batch.length;
  let end = at;
  while (end < batch.length) {
    const n = batch[end] + 5;
    const next = end + n + ((batch[end + n - 2] << 8) | batch[end + n - 1]);
    if (next > batch.length) return batch.length;
    if (end > at && next - at > max) break;
    end = next;
  }
  return end;
}
