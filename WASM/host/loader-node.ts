// The Node loader (§12.9): runs the package's host blob's script on the Node platform
// (platform-node.ts), the same blob the native binary is built with. It keeps no other
// host blobs: a Node node updates with its package.
//
//   node build/host/loader-node.js --policy ./allowed-keys.json --dir ./data \
//        --listen 0.0.0.0:7000 [--guest-timeout 5000] [--guest-memory 64]

import { runInThisContext } from "node:vm";
import { dec, errMessage } from "./util.js";
import { nodePlatform } from "./platform-node.js";
import { readHostBlob } from "./host-blob.js";
import { packageHostBlob } from "./crypto-node.js";
import type { PlatformDispatchers } from "./abi.js";

const platform = nodePlatform(process.argv.slice(2));
Object.assign(globalThis, { bridge: platform.bridge, __fs: platform.fs, __net: platform.net, __udp: platform.udp });
runInThisContext(dec.decode(readHostBlob(packageHostBlob()).script), { filename: "host.js" });
process.on("SIGINT", () => process.exit(0));
(globalThis as unknown as PlatformDispatchers).runMain().catch((e: unknown) => {
  console.error("ERROR: " + errMessage(e));
  process.exit(1);
});
