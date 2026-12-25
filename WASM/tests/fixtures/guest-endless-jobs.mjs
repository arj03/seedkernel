import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// A page's clock moves a millisecond or so at a time, and native Windows' more: code whose
// time is up must not go on because the clock has yet to move.
const real = performance.now.bind(performance);
performance.now = () => Math.floor(real());

const wasmRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { createWebRealm } = await import(pathToFileURL(join(wasmRoot, "build/host/engine-web.js")).href);

// Every job queues two more, so what the call leaves behind never runs dry.
const realm = await createWebRealm({
  source: `function again() { const p = Promise.resolve(); p.then(again); p.then(again); }
  function onHost() { again(); return new Promise(() => {}); }`,
  hostCall: async () => new Uint8Array(),
  deadlineMs: 100,
  memoryLimitBytes: 16 << 20,
});
await realm.call(new Uint8Array(33)).catch(() => {});
realm.dispose();
