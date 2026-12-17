// Datagram addresses (§12.7): a candidate's `host:port`, IPv6 as bytes and as text, and a
// `quic://` destination. Apart from udp.js, since the rest of the transport reads them too
// (core.js checks a `quic://` address and counts an IPv6 source by its /64), and a transport
// without UDP (no-udp.js) keeps these and drops the paths.

const CANDIDATE = /^(?:((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})|\[([0-9a-f:]{2,39})\]):(\d{1,5}|\*)$/;
const QUIC_SCHEME = "quic://";
/** The label of the host's `udp` listener this transport runs QUIC on (udp.js). */
const LISTENER_QUIC = "quic";

/** An address, as sent to: `port` 0 is `host:*`, any port of a hard NAT. `b` is the host as
 *  `link/udpSend` takes it: `[4][ip 4]` or `[16][ip 16]`, or a name as `[0][len u8][name]`. */
function addrOf(host, port) {
  if (host.includes(":")) return { host, port, b: concatBytes([Uint8Array.of(16), ipv6Bytes(host)]) };
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) return { host, port, b: Uint8Array.of(4, ...v4.slice(1).map(Number)) };
  const name = utf8Encode(host);
  return { host, port, b: concatBytes([Uint8Array.of(0, name.length), name]) };
}

/** The 16 bytes of an IPv6 address in the shape `isIPv6` takes. */
function ipv6Bytes(text) {
  const [head, tail] = text.split("::");
  const groups = (part) => (part ? part.split(":").map((g) => parseInt(g, 16)) : []);
  const front = groups(head), back = groups(tail);
  const all = tail === undefined ? front : [...front, ...new Array(8 - front.length - back.length).fill(0), ...back];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) writeU16BE(out, 2 * i, all[i]);
  return out;
}

/** Whether `text` is an IPv6 address in lowercase hex: eight groups, or fewer around one
 *  `::`, with no zone and no IPv4 tail. */
function isIPv6(text) {
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h === "" ? [] : h.split(":")));
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}

/** The 16 bytes of an IPv6 address at `at`, as RFC 5952 writes them: lowercase, no leading
 *  zeros, and the longest run of two or more zero groups, the first of equals, as `::`. */
function ipv6Text(b, at = 0) {
  const g = [];
  let run = -1, runLen = 1;
  for (let i = 0, zeros = 0; i < 8; i++) {
    const v = readU16BE(b, at + 2 * i);
    g.push(v.toString(16));
    zeros = v === 0 ? zeros + 1 : 0;
    if (zeros > runLen) { run = i - zeros + 1; runLen = zeros; }
  }
  return run < 0 ? g.join(":") : `${g.slice(0, run).join(":")}::${g.slice(run + runLen).join(":")}`;
}

function candidateOf(text) {
  const m = CANDIDATE.exec(text);
  if (!m || (m[2] !== undefined && !isIPv6(m[2]))) return null;
  const host = m[1] ?? m[2];
  if (m[3] === "*") return addrOf(host, 0);
  const port = Number(m[3]);
  return port > 0 && port < 65536 ? addrOf(host, port) : null;
}

/** The peer a `quic://` destination names, `[n u8][ip n][port u16]`, or null: it must be an
 *  IP address, since the connection is taken only from the address it dials. */
function quicTarget(dest) {
  const c = dest.startsWith(QUIC_SCHEME) ? candidateOf(dest.slice(QUIC_SCHEME.length)) : null;
  if (!c || c.port === 0 || c.b[0] === 0) return null;
  const out = new Uint8Array(c.b.length + 2);
  out.set(c.b);
  writeU16BE(out, c.b.length, c.port);
  return out;
}
