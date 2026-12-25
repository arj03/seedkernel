// The transport's signed defaults, written into manifest.guest.config.

/** The largest frame, and so the largest application message. It must fit ws.wasm's
 *  scratch and the host's MAX_LINK_READ_BYTES (tests/transport.test.mjs). */
export const MAX_FRAME_BYTES = 2 * 1024 * 1024;

export const TRANSPORT_APP_CONFIG = Object.freeze({
  connsPerPeer: 1,
  maxHalfOpenUnverified: 1024,
  maxHalfOpenPerSource: 8,
  maxHalfOpenVerified: 256,
  maxAuthedLinks: 256,
  maxFrameBytes: MAX_FRAME_BYTES,
  maxPreAuthQueueSlices: 4096,
  linkIdleTimeoutMs: 300_000,
  // How long a link may hear nothing from its peer before it looks at its line, asking for
  // a keepalive if the line is idle; twice this without news drops the link (ake.js
  // `lookAtLine`). 0 looks at no line, though an accept still asks once authenticated and
  // every ask is answered.
  linkKeepaliveMs: 15_000,
  // How long a correlation waits to hear from its peer, once the request has gone out and
  // while no longer message is coming in. Set it below the invocation deadline for an app to
  // have time to try another holder.
  requestTimeoutMs: 10_000,
  admitPeers: Object.freeze([]),
  // Peers to dial, as `pk[.secret]@dest` (core.js `peerRef`). Deployment-specific, so set
  // in LOCAL (§12.6.3).
  peers: Object.freeze([]),
  // The dialing side's whole handshake deadline.
  handshakeTimeoutMs: 10_000,
  // The shorter clock an accept runs until a msg1 opens under the contact secret, unless it
  // came through a relay (ake.js `boot`).
  unverifiedTimeoutMs: 2_000,
  // Frames per direction between key ratchets.
  rekeyAfterFrames: 1 << 24,
  // Direct upgrades, over UDP or WebRTC (direct.js): negotiations at once without an
  // authenticated link, and how long one may take to open its data link.
  maxDirectNegotiating: 256,
  directConnectTimeoutMs: 30_000,
  // STUN/TURN servers (RTCConfiguration.iceServers) beside the relay's own STUN (direct.js).
  // Empty asks the relay alone.
  iceServers: Object.freeze([]),
});
