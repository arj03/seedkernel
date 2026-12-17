// The web transport's stand-in for quic.js and udp.js (scripts/guest-source.mjs
// `WEB_PARTS`): a page has no datagram sockets, so it has no UDP path and no `quic://` link.
// What the rest of the transport reaches on a page answers as a host with no socket would:
// a negotiation offered on UDP (direct.js) has no route, so WebRTC is offered next, and a
// `quic://` dial (core.js) has none. The `datagrams` and `listening` events, and the QUIC
// channel's `runOnQuic`, never come where no socket is lent.

class Udp {
  open() { return Promise.resolve(null); }
  dialQuic() { return Promise.resolve(null); }
  onWake() { return Infinity; }
}
