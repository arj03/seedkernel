// Node's datagram sockets (datagrams.ts `RawDatagrams`): a `node:dgram` socket per bind,
// dual-stack where the machine has IPv6. The Node platform hands them to the host
// (host/platform-node.ts), which lends them to the UDP bundle (§12.7).
import { createSocket, type Socket } from "node:dgram";
import { lookup } from "node:dns";
import { isIPv4 } from "node:net";
import { networkInterfaces } from "node:os";
import { groupEnd, type RawDatagrams } from "./datagrams.js";
import { concatBytes, dec, readU32BE } from "../host/util.js";

/** Where the host of the send-batch datagram at `at` ends. A datagram is `[host][port u16]
 *  [len u16][bytes]`, the host `[4][ip 4]` or `[16][ip 16]` as the read batches spell it, or
 *  a name as `[0][len u8][name utf8]`; another first byte is no host. */
function hostEnd(batch: Uint8Array, at: number): number {
  const n = batch[at];
  return n === 4 || n === 16 ? at + 1 + n : n === 0 ? at + 2 + (batch[at + 1] ?? 0) : Infinity;
}

/** Each datagram of a send batch, in order, its host as text. The host has checked each
 *  socket's group lies within the batch; a datagram that names no host or runs past its
 *  group throws, the batch's later ones unvisited. */
export function forEachDatagram(batch: Uint8Array, fn: (id: number, host: string, port: number, bytes: Uint8Array) => void): void {
  // A batch is mostly one path's, so a host spelled as the one before is that one's text.
  let last = -1, lastEnd = -1, host = "";
  for (let at = 0; at < batch.length;) {
    const id = readU32BE(batch, at), end = groupEnd(batch, at);
    for (let d = at + 8; d < end;) {
      const p = hostEnd(batch, d), n = batch[d];
      const next = p + 4 > end ? Infinity : p + 4 + ((batch[p + 2] << 8) | batch[p + 3]);
      if (next > end) throw new Error("datagrams: a malformed datagram");
      if (last < 0 || !sameSpan(batch, last, lastEnd, d, p)) {
        host = n === 4 ? batch.subarray(d + 1, p).join(".")
          : n === 16 ? Array.from({ length: 8 }, (_, i) => ((batch[d + 1 + 2 * i] << 8) | batch[d + 2 + 2 * i]).toString(16)).join(":")
            : dec.decode(batch.subarray(d + 2, p));
      }
      last = d;
      lastEnd = p;
      fn(id, host, (batch[p] << 8) | batch[p + 1], batch.subarray(p + 4, next));
      d = next;
    }
    at = end;
  }
}

/** Whether the bytes from `a` to `aEnd` spell those from `b` to `bEnd`. */
function sameSpan(batch: Uint8Array, a: number, aEnd: number, b: number, bEnd: number): boolean {
  if (aEnd - a !== bEnd - b) return false;
  for (let i = 0; a + i < aEnd; i++) {
    if (batch[a + i] !== batch[b + i]) return false;
  }
  return true;
}

/** The 16 bytes of an IPv6 address's text, as an OS spells one: any zone dropped. */
export function ipv6Bytes(text: string): Uint8Array {
  const [head, tail] = text.split("%")[0].split("::");
  const groups = (part?: string) => (part ? part.split(":").map((g) => parseInt(g, 16)) : []);
  const front = groups(head), back = groups(tail);
  const all = tail === undefined ? front : [...front, ...new Array<number>(8 - front.length - back.length).fill(0), ...back];
  const out = new Uint8Array(16);
  all.forEach((w, i) => { out[2 * i] = w >> 8; out[2 * i + 1] = w & 255; });
  return out;
}

/** IPv4 as a dual-stack socket sends to and hears from it. */
const MAPPED = "::ffff:";

/** A socket on `port` (0 for one the OS picks): `udp6` taking IPv4 too, or `udp4` on a
 *  machine without IPv6. */
function bound(type: "udp4" | "udp6", bufferBytes: number, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const s = createSocket({ type, ipv6Only: false, recvBufferSize: bufferBytes, sendBufferSize: bufferBytes });
    s.once("error", reject);
    s.bind(port, () => { s.off("error", reject); resolve(s); });
  });
}

let dualStack = true;

/** Node's raw datagram sockets. */
export function nodeRawDatagrams(): RawDatagrams {
  const sockets = new Map<number, { send(bytes: Uint8Array, port: number, host: string): void; close(): void }>();
  let seq = 0;
  return {
    async bind(deliver, bufferBytes, _heldBytes, port) {
      let s: Socket;
      try {
        s = await bound(dualStack ? "udp6" : "udp4", bufferBytes, port);
      } catch (err) {
        // A port in use is the port's failure, not a machine without IPv6.
        if (!dualStack || (err as NodeJS.ErrnoException).code === "EADDRINUSE") throw err;
        dualStack = false;
        s = await bound("udp4", bufferBytes, port);
      }
      const six = dualStack;
      // A send that fails is a lost datagram, which the stream already expects.
      s.on("error", () => {});
      // Node hands over one datagram per callback. They go to `deliver` together once the
      // poll phase has read what the socket holds (`setImmediate`), as the native loop
      // hands a socket's datagrams over in one call.
      let heard: Uint8Array[] = [];
      const flush = () => {
        const batch = heard.length === 1 ? heard[0] : concatBytes(heard);
        heard = [];
        deliver(batch);
      };
      // The last sender's address and its bytes: a socket hears mostly one.
      let lastFrom = "", ip: Uint8Array = new Uint8Array(0);
      s.on("message", (msg, from) => {
        if (from.address !== lastFrom) {
          lastFrom = from.address;
          // IPv4 as itself, though a dual-stack socket hears it IPv4-mapped.
          const a = lastFrom.startsWith(MAPPED) ? lastFrom.slice(MAPPED.length) : lastFrom;
          ip = a.includes(":") ? ipv6Bytes(a) : Uint8Array.from(a.split("."), Number);
        }
        const batch = new Uint8Array(5 + ip.length + msg.length);
        batch[0] = ip.length;
        batch.set(ip, 1);
        const at = 1 + ip.length;
        batch[at] = from.port >> 8;
        batch[at + 1] = from.port & 255;
        batch[at + 2] = msg.length >> 8;
        batch[at + 3] = msg.length & 255;
        batch.set(msg, at + 4);
        if (heard.length === 0) setImmediate(flush);
        heard.push(batch);
      });
      let sending = 0, closing = false;
      // Called once: by close() with nothing in flight, or by the last send it waited for.
      const shut = () => { s.close(); };
      const sent = () => { if (--sending === 0 && closing) shut(); };
      const to = (bytes: Uint8Array, port: number, host: string) => {
        sending++;
        // A port or address the OS refuses (port 0 throws synchronously) is a lost datagram,
        // as the contract says, not an exception out of the socket callback.
        try { s.send(bytes, port, host, sent); } catch { sent(); }
      };
      // The address the last host was sent to, "" for a name: a socket sends mostly to one.
      let lastHost: string | null = null, lastDest = "";
      const id = ++seq;
      sockets.set(id, {
        send(bytes, port, host) {
          if (closing) return;
          if (host !== lastHost) {
            lastHost = host;
            lastDest = !six || host.includes(":") ? host : isIPv4(host) ? MAPPED + host : "";
          }
          if (lastDest !== "") to(bytes, port, lastDest);
          else {
            // A name, as a STUN server's: its IPv4 address, as on an IPv4 socket.
            sending++;
            lookup(host, { family: 4 }, (err, address) => {
              if (err || closing) sent();
              else try { s.send(bytes, port, MAPPED + address, sent); } catch { sent(); }
            });
          }
        },
        // Behind what is still being sent, a stream's CLOSE among it.
        close() {
          if (closing) return;
          closing = true;
          if (sending === 0) shut();
        },
      });
      return { id, port: s.address().port };
    },
    send: (batch) => forEachDatagram(batch, (id, host, port, bytes) => sockets.get(id)?.send(bytes, port, host)),
    close: (id) => { sockets.get(id)?.close(); sockets.delete(id); },
    // IPv6 only while sockets are dual-stack.
    addresses: () => Object.values(networkInterfaces()).flat()
      .filter((a) => a !== undefined && (dualStack || a.family === "IPv4")).map((a) => a!.address).join("\n"),
  };
}
