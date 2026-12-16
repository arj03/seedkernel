// The bundle, shell and host scaffolding the test suites share: sodium init, the author
// and guest fixtures, and the test-only module host.

import { spawn } from "node:child_process";
import { callerOf, joined } from "./bytes.mjs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readFileSync } from "node:fs";
import { importBuilt, makeAuthor } from "./testkit.mjs";

export const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const imp = importBuilt(root);

export const { loadCrypto } = await imp("build/host/crypto-node.js");
export const { ModuleTable: JsModuleLoader } = await imp("build/host/module-table.js");
export const { bootShell } = await imp("build/host/shell-core.js");
export const { bootNodeShell } = await imp("build/host/shell-node.js");
export const { TransportHost } = await imp("build/services/link.js");

// The host's crypto from the package's host blob, ML-DSA-65 signing included, which the
// hybrid manifest suite needs (§12.4).
export const sodium = await loadCrypto();
export const generateKeyPair = () => sodium.crypto_sign_keypair();

// One contact secret for the whole harness. In production each node has its own and
// hands it out with its address; one value here just means every test node is reachable
// by every other.
export const TEST_CONTACT = new Uint8Array(32).fill(3);
export const { createGuestSeam, CallBudget } = await imp("build/host/guest-seam.js");
export const { appSignScope, slotSignScope } = await imp("build/services/identity.js");
/** The bytes an app's scope adds after `DOMAIN_guest`: `app_len u8 ‖ app`. */
export const guestSignScope = (app) => appSignScope(null, app).scope;
/** A seam called straight from a test, with the budget a realm would pass: an unbounded
 *  segment with no causal root and a fresh spend record. An answer in parts comes back
 *  joined, as the guest would read it. */
export const withTestBudget = (seam) => (name, payload) => {
  const r = seam(name, payload, new CallBudget(Infinity, undefined, { consumedMs: 0 }));
  return r instanceof Promise ? r : joined(r);
};
export const ALL_HOST_SERVICES = ["identity", "fs", "timer", "link"];
export const TEST_TIMERS = { arm() {}, clear() {} };
/** Local service routing under which nothing claims any id. */
export const TEST_CALL_LOCAL = () => null;
export const { readOp, writeOp } = await imp("build/host/op-frame.js");
export const { utf8Encode, utf8Decode } = await imp("build/host/utf8.js");
/** Is this realm argument the host's wake event (§12.3)? */
export { joined };
export const isWake = (arg) => arg.length > 33 && callerOf(arg).fromHost && readOp(callerOf(arg).body).op === "wake";
export const { MemoryFs } = await imp("build/services/fs-memory.js");
export const { identityService } = await imp("build/services/identity.js");
export const { fsService } = await imp("build/services/fs.js");
export const { timerService } = await imp("build/services/timer.js");
export const { linkService } = await imp("build/services/link.js");
/** Every host service's handlers over a stand-in backend, so a test seam may declare any
 *  of them. `backends` replaces a stand-in. */
export const testServices = (backends = {}) => {
  const b = {
    identity: appSignScope(sodium.crypto_sign_keypair(), "test"),
    fs: new MemoryFs(),
    timer: TEST_TIMERS,
    link: { open: () => ({ linkId: 0, stream: false }), send() {}, close() {}, deliver: async () => new Uint8Array(0) },
    ...backends,
  };
  return { identity: identityService(sodium, b.identity), fs: fsService(b.fs), timer: timerService(b.timer), link: linkService(b.link) };
};
export const enc = new TextEncoder();
export const { NodeFs, nodeRawFiles } = await imp("build/services/fs-node.js");
export const { FilesFs } = await imp("build/services/fs-files.js");
export const { createWebRealm } = await imp("build/host/engine-web.js");
export const { toHex, fromHex, concatBytes, writeU32BE, HOST_CALLER } = await imp("build/host/util.js");
/** A realm entered as the host, as the shell enters one for its own calls: every call gets
 *  kind 0 and the zero caller in front, so the guest's `onHost` takes the test's bytes as
 *  given. For tests of the realm itself; a shell frames its own calls. */
export const hostRealm = async (opts) => {
  const realm = await createWebRealm(opts);
  return {
    call: (payload, ...rest) => realm.call([HOST_CALLER, ...[payload].flat()], ...rest),
    dispose: () => realm.dispose(),
  };
};
export { bytesEqual } from "./bytes.mjs";

// Install's admission step (§12.4): tests use the same code path an install does.
export const { hybridAuthorId, FreshnessMarks, verifyBundle, loadBundleModules }
  = await imp("build/host/bundle.js");
export const { guestOpFraming, authorBundle } = await imp("build/scripts/bundle-author.js");
export const { policyFromJson, authorAllowlist, checkHostGates } = await imp("build/host/policy.js");
export const { ML_DSA65_PK_LEN, ML_DSA65_SIG_LEN } = await imp("build/host/pq.js");

// Every app is a guest (§12.4), so every test bundle declares one. Tests that do not
// exercise the guest use this minimal program, which takes every kind of caller, so it
// serves whatever a test's manifest claims.
export const GUEST_TEXT = "function onHost() { return new Uint8Array([1]); } function onPeer() { return new Uint8Array([1]); } function onApp() { return new Uint8Array([1]); }";
export const GUEST_BYTES = new TextEncoder().encode(GUEST_TEXT);
export const GUEST = (extra = {}) => ({ requires: [], ...extra });

/** A manifest author (§12.4): the Ed25519 half, the ML-DSA-65 half, and the 32-byte id
 *  derived from both. Tests use `a.id` wherever the runtime names an author (policy,
 *  freshness marks, revocation) and pass the whole object to `signTestBundle`, so none
 *  can use half an identity. */
export const testAuthor = () => makeAuthor(sodium);

/** A Node-platform node for one test: `bootNodeShell` (shell-node.ts) with no network.
 *  Use it instead of {@link bootTestShell} for the disk-backed parts: NodeFs on a data
 *  directory and a file-backed freshness store. */
export const boot = async (cfg) => (await bootNodeShell(cfg)).shell;

/** A node for one test, through the shared assembly (`bootShell`, §12.8). The platform
 *  members are passed flat, as the assembly takes them; it offers no optional service
 *  unless `services` names it, since most bundles here require none.
 *
 *  `transportAuthor` boots a small signed link occupant for explicit replacement tests. */
export async function bootTestShell({ transportAuthor, services, ...opts } = {}) {
  const identity = opts.identity ?? generateKeyPair();
  const fixtureSource = "const FIXTURE_TRANSPORT = true; function onHost() { return new Uint8Array(); } function onApp() { return new Uint8Array(); }";
  const transport = transportAuthor ? {
    transport: { bundle: authorBundle(sodium, transportAuthor, {
      app: "fixture-transport", version: 1, modules: [], services: ["_fixture-transport"],
      guestSource: fixtureSource, guestRequires: ["link"],
    }).blob },
  } : {};
  const { shell } = await bootShell({
    sodium,
    modules: new JsModuleLoader(),
    freshnessStore: new FreshnessMarks(),
    ...opts,
    services: { ...transport, ...services },
    identity,
    ...(opts.createRealm ? { createRealm: probed(transportAuthor ? async (o) =>
      o.source.endsWith(fixtureSource)
        ? { call: async () => new Uint8Array(), dispose() {} }
        : opts.createRealm(o) : opts.createRealm) } : {}),
  });
  return shell;
}

/** Whether a realm argument is the install's entrypoint probe (§12.3), kind 255. */
const isProbe = (input) => (Array.isArray(input) ? input[0]?.[0] : input?.[0]) === 255;

/** A stand-in realm factory whose realms answer the install's entrypoint probe as a guest
 *  defining all three entrypoints would, so a stub that answers nothing still installs.
 *  Every other call reaches the stub as it came. */
export const probed = (createRealm) => async (o) => {
  const realm = await createRealm(o);
  const call = realm.call.bind(realm);
  realm.call = (input, ...rest) => isProbe(input) ? Promise.resolve(Uint8Array.of(0b111)) : call(input, ...rest);
  return realm;
};

/** `verifyBundle`, then `admit`, then module loading (§12.4), for the policy and
 *  integrity tests that use their own module host without a shell. `admit` is awaited:
 *  a predicate may return a Promise, and treating one as a verdict would fail open. */
export async function loadBundle(host, blob, admit) {
  const v = verifyBundle(sodium, blob);
  if (!(await admit(v))) throw new Error("admit rejected");
  return installBundle(host, v);
}

// The empty payload, for a module whose `handle` takes no meaningful input.
export const EMPTY = new Uint8Array(0);

// A fresh module table (§3). It holds no policy, only the map.
export class TestModuleHost {
  constructor(loader) { this.loader = loader; this.slots = new Map(); this.names = new Map(); }
  build(mods) { return this.loader.build(mods); }
  adopt(key, modules, names = []) {
    this.slots.get(key)?.dispose();
    this.slots.set(key, modules);
    this.names.set(key, names);
  }
  async bindAll(key, mods) { this.adopt(key, await this.build(mods), mods.map((m) => m.name)); }
  callModule(key, name, payload, deadlineMs) {
    // PureModules.call resolves `{ bytes, ms }`; the direct-call tests want the bytes.
    const p = this.slots.get(key)?.call(name, payload, deadlineMs);
    return p ? p.then((r) => r.bytes) : Promise.resolve(null);
  }
  isBound(key, name) { return this.names.get(key)?.includes(name) ?? false; }
  removeApp(key) {
    const slot = this.slots.get(key);
    if (!slot) return 0;
    const n = this.names.get(key)?.length ?? 0;
    slot.dispose(); this.slots.delete(key); this.names.delete(key); return n;
  }
}
export const testHost = (loader) => new TestModuleHost(loader);
export const installBundle = async (host, v) => {
  const modules = await loadBundleModules(host, v);
  host.adopt(v.manifest.app, modules, v.modules.map(({ mod }) => mod.name));
  return { manifest: v.manifest, author: v.author, authorKeys: v.authorKeys, guestSource: v.guestSource };
};
export async function makeHost() {
  return { host: testHost(new JsModuleLoader()) };
}

export const forwarderBytes = new Uint8Array(readFileSync(join(root, "build/forwarder.wasm")));

/** Run the Node loader (host/loader-node.ts) as a process on `stdin`. `until` resolves with
 *  the first match of a pattern in its stderr, and `log` reads the stderr so far. */
export function spawnLoader(args, { cwd, env, stdin } = {}) {
  const child = spawn(process.execPath, [join(root, "build/host/loader-node.js"), ...args], { cwd, env });
  let err = "";
  const out = [];
  child.stderr.on("data", (b) => { err += b; });
  child.stdout.on("data", (b) => { out.push(b); });
  child.stdin.end(stdin ?? Buffer.alloc(0));
  const until = (re) => new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no ${re} in:\n${err}`)), 20000);
    const look = () => {
      const m = err.match(re);
      if (m) { clearTimeout(t); resolve(m); }
    };
    child.stderr.on("data", look);
    look();
  });
  const exit = new Promise((resolve) => child.on("exit", (code) => resolve({ code, out: Buffer.concat(out), err })));
  return { child, until, exit, log: () => err };
}

// Install one verified module as `app`'s whole module set. Async, since each module
// starts in its own worker and this returns once it has loaded.
export async function installMod(host, app, module, wasm) {
  await host.bindAll(app, [{ name: module, wasm }]);
}

export { signTestBundle, verifyTestBundle } from "./bundle-fixtures.mjs";
