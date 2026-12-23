// The Node library shell (§12): a node in this process, on the same platform the Node
// loader runs a host blob on (platform-node.ts) and assembled by the same host code
// (platform.ts), with the package's own host blob for its engine and crypto. It knows
// nothing about any app: every app arrives as a signed bundle (§12.4) whose author must
// pass the policy.
import { nodePlatform } from "./platform-node.js";
import { platformHost, tcpChannels, type NodeSetup } from "./platform.js";
import type { BootResult } from "./shell-core.js";
import { type ChannelFactory, type LocalChannels } from "../services/socket-seam.js";

/** Assemble a node in this process through the host's own `standUp`. */
export function bootNodeShell(opts: NodeSetup): Promise<BootResult> {
  return platformHost(nodePlatform()).standUp(opts);
}

/** TCP over node:net and nothing else, the platform's own sockets: a `ChannelFactory` for
 *  a caller that assembles a node with `bootShell` itself. */
export function nodeChannels(): ChannelFactory {
  return tcpChannels(nodePlatform().net);
}

/** Local sockets over node:net, for reaching a node's control endpoint from a library
 *  (seedkernel-wasm/control `controlInvoke`). */
export function nodeLocalChannels(): LocalChannels {
  return tcpChannels(nodePlatform().net).local!;
}

/** Node's datagram sockets, the `transport.datagrams` option for a caller that assembles a
 *  node with `bootShell` itself: the transport runs its UDP paths over them (§12.7). */
export { nodeRawDatagrams as nodeDatagrams } from "../services/datagrams-node.js";
