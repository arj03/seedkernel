import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const wasmRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { createWebRealm } = await import(pathToFileURL(join(wasmRoot, "build/host/engine-web.js")).href);

// A promise's executor and a thenable's `then` turn what they throw into a rejection, an
// interrupt included, so each of these goes on from the code its deadline stopped.
const SPIN = "for (;;) {}";
for (const body of [
  `for (;;) new Promise(() => { ${SPIN} });`,
  `(function again() { new Promise(() => { ${SPIN} }).catch(again); })();`,
  `(function again() { Promise.resolve({ then() { ${SPIN} } }).catch(again); })();`,
]) {
  const realm = await createWebRealm({
    source: `function onHost() { ${body} return new Uint8Array(1); }`,
    hostCall: async () => new Uint8Array(),
    deadlineMs: 100,
  });
  await realm.call(new Uint8Array(33)).catch(() => {});
  realm.dispose();
}
