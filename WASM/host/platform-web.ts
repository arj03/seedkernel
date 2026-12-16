// The platform over the Web APIs (§12.9): WebAssembly, workers and crypto.getRandomValues,
// which Node has too. The engine table over WebAssembly and `webBridge` are what the Node
// platform (platform-node.ts) shares with the browser's; `browserPlatform` is the browser's
// whole platform, which a page stands its host up on: `platformHost(browserPlatform(...))`.
//
// A page has no slots. The origin that serves it is its trust root, so it runs the host
// modules and blob it is served and takes no updates. It imports the host rather than
// evaluating the blob's script, so it is served build/host-web.skb, the blob without one.
// It has no TCP or UDP sockets: it stands its node up through the host's `standUp`
// (platform.ts) with its own channels (WebSocket, WebRTC).

import { ModuleTable } from "./module-table.js";
import { memoryRawFiles } from "../services/fs-memory.js";
import type { PureModules } from "./bundle.js";
import type { EngineImports, EngineInstance } from "./engine-realm.js";
import type { RawFiles } from "../services/fs-files.js";
import type { Platform } from "./platform.js";
import type { HostBridge, WholeEngine } from "./abi.js";

/** The parts of a host blob, unchecked: a page's own code can run on the blob's wasm
 *  without fetching it again (its libsodium.wasm, under its own glue). */
export { readHostBlob } from "./host-blob.js";

// ── the engine table over WebAssembly ─────────────────────────────────────────

/** WASI errno values, the spec's numbers. */
const ERRNO_SUCCESS = 0, ERRNO_INVAL = 28, ERRNO_NOSYS = 52;

/** The engine's WASI imports, answered as native answers them (native/qjs/qjs.go): the
 *  clock and entropy, and ENOSYS for everything else. */
function wasiImports(module: WebAssembly.Module, memory: () => WebAssembly.Memory): Record<string, () => number> {
  const fns: Record<string, (...args: never[]) => number> = {};
  for (const imp of WebAssembly.Module.imports(module)) {
    if (imp.module !== "wasi_snapshot_preview1" || imp.kind !== "function") continue;
    fns[imp.name] = () => ERRNO_NOSYS;
  }
  fns.clock_time_get = ((clockId: number, _precision: bigint, out: number): number => {
    let ns: bigint;
    if (clockId === 0) ns = BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6));
    else if (clockId === 1) ns = BigInt(Math.round(performance.now() * 1e6));
    else return ERRNO_INVAL;
    new DataView(memory().buffer).setBigUint64(out, ns, true);
    return ERRNO_SUCCESS;
  }) as never;
  // The engine creates no runtime without entropy: it seeds the hash tables and Math.random.
  fns.random_get = ((ptr: number, len: number): number => {
    fillRandom(new Uint8Array(memory().buffer, ptr, len));
    return ERRNO_SUCCESS;
  }) as never;
  fns.proc_exit = (() => { throw new Error("engine: proc_exit"); }) as never;
  return fns as Record<string, () => number>;
}

/** Compiled modules by their bytes, so a realm per app compiles the engine once. */
const compiled = new WeakMap<Uint8Array, WebAssembly.Module>();
/** The engine table over WebAssembly, synchronous as the platform ABI's is: `imports` with
 *  the engine's WASI beside them. Chromium compiles a module the size of qjs.wasm
 *  synchronously on a page's main thread. */
export const syncWebEngine = (wasm: Uint8Array, imports: EngineImports): EngineInstance => {
  let mod = compiled.get(wasm);
  if (!mod) {
    mod = new WebAssembly.Module(wasm as BufferSource);
    compiled.set(wasm, mod);
  }
  let memory!: WebAssembly.Memory;
  const instance = new WebAssembly.Instance(mod,
    { ...imports, wasi_snapshot_preview1: wasiImports(mod, () => memory) } as WebAssembly.Imports);
  const exports = instance.exports as Record<string, unknown>;
  memory = Object.values(exports).find((v) => v instanceof WebAssembly.Memory) as WebAssembly.Memory;
  // A reactor initializes wasi-libc once, before any other export.
  (exports._initialize as (() => void) | undefined)?.();
  return {
    exported: (name) => {
      const fn = exports[name];
      if (typeof fn !== "function") throw new Error(`engine: no export "${name}"`);
      return fn as (...args: number[]) => number;
    },
    grow: (pages) => { try { return memory.grow(pages); } catch { return -1; } },
    global: (name) => {
      const g = exports[name];
      return g instanceof WebAssembly.Global ? Number(g.value) : null;
    },
    read: (ptr, len) => new Uint8Array(memory.buffer, ptr, len).slice(),
    view: (ptr, len) => new Uint8Array(memory.buffer, ptr, len),
    write: (ptr, bytes) => { new Uint8Array(memory.buffer).set(bytes, ptr); },
    // Nothing to release: the instance goes with its last reference.
    dispose: () => {},
  };
};

/** Fill `out` from the platform CSPRNG (WebCrypto, on Node and in browsers), which fills
 *  at most 64 KiB per call. */
function fillRandom(out: Uint8Array): Uint8Array {
  for (let at = 0; at < out.length; at += 65536) crypto.getRandomValues(out.subarray(at, at + 65536));
  return out;
}

/** `n` bytes from the platform CSPRNG: the entropy the host's crypto draws for libsodium's
 *  `randombytes_buf`, whose wasm build would otherwise draw one byte per call, and for
 *  ML-DSA-65's signing hedge. */
export const randomBytes = (n: number): Uint8Array => fillRandom(new Uint8Array(n));

/** AES-256-GCM by WebCrypto, which answers only asynchronously. A page has no SHA-256 of its
 *  own, so the host hashes with libsodium (abi.ts). Every argument is read before this
 *  returns, as the seam's borrowed views require: WebCrypto copies what it is called with,
 *  and what waits behind the key import is copied first. */
function gcm(use: "encrypt" | "decrypt", key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, msg: Uint8Array): Promise<ArrayBuffer> {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("platform: no WebCrypto (globalThis.crypto.subtle) available");
  const params = { name: "AES-GCM", iv: nonce.slice(), additionalData: ad.slice() };
  const data = msg.slice();
  return s.importKey("raw", key as BufferSource, "AES-GCM", false, [use]).then((k) => s[use](params, k, data));
}
export const webSymmetric: Pick<HostBridge, "aesGcmSeal" | "aesGcmOpen"> = {
  aesGcmSeal: (key, nonce, ad, pt) => gcm("encrypt", key, nonce, ad, pt),
  aesGcmOpen: (key, nonce, ad, ct) => gcm("decrypt", key, nonce, ad, ct).catch(() => null),
};

// ── the platform ─────────────────────────────────────────────────────────────

/** The bridge members the Node and browser platforms share. */
export type WebBridge = Pick<HostBridge, "random" | "aesGcmSeal" | "aesGcmOpen"> & WholeEngine;

/** Entropy, private modules in workers and the engine over WebAssembly, and the release of
 *  every module they hold. */
export function webBridge(): { bridge: WebBridge; teardown(): void } {
  const moduleTable = new ModuleTable();
  const built = new Set<PureModules>();
  return {
    bridge: {
      random: randomBytes,
      ...webSymmetric,
      // Each module in a worker of its own (module-table.ts), the only way V8 stops a call.
      modules: {
        async build(mods) {
          const m = await moduleTable.build(mods);
          built.add(m);
          return { call: m.call, dispose() { built.delete(m); m.dispose(); } };
        },
      },
      engine: syncWebEngine,
    },
    teardown() {
      for (const m of built) m.dispose();
      built.clear();
    },
  };
}

export interface BrowserPlatformOptions {
  /** The host blob the page is served (build/host-web.skb): its realm engine and its crypto. */
  hostBlob: Uint8Array;
  /** Where the node keeps its files: its `fs`, and the freshness marks beside it. Default:
   *  memory, gone with the page. */
  files?: RawFiles;
}

/** A page's platform, and the release of every module and instance its host holds. */
export function browserPlatform(o: BrowserPlatformOptions): Platform & { teardown(): void } {
  const web = webBridge();
  return {
    bridge: {
      ...web.bridge,
      hostBlob: () => o.hostBlob,
    },
    fs: o.files ?? memoryRawFiles(),
    teardown: web.teardown,
  };
}
