// Explicit replacement targets a slot, independently of its author's identity.
import assert from "node:assert/strict";
import {
  sodium, generateKeyPair, authorBundle, testAuthor, bootShell, MemoryFs,
  FreshnessMarks, toHex, concatBytes, imp, withTestBudget, probed,
} from "./fixtures.mjs";

const { DEFAULT_MAX_APP_SLOTS } = await imp("build/host/wasm-limits.js");
const alice = testAuthor(), bob = testAuthor(), carol = testAuthor();
const bundle = (author, app, version = 1, extra = {}) => authorBundle(sodium, author, {
  app, version, modules: [], guestSource: "function onHost() { return new Uint8Array(); } function onPeer() { return new Uint8Array(); } function onApp() { return new Uint8Array(); }",
  guestRequires: [], guestConfig: { tag: version }, ...extra,
}).blob;
const linkBundle = (author, version = 1, extra = {}) => bundle(author, "transport", version, {
  guestRequires: ["identity", "link"], services: ["_net"], ...extra,
});

async function node({ transport, store = new FreshnessMarks(), admit = () => true } = {}) {
  const records = [], control = { hook: null };
  const identity = generateKeyPair();
  const result = await bootShell({
    sodium, identity, freshnessStore: store,
    services: { fs: new MemoryFs(), transport }, admit,
    createRealm: probed(async (o) => {
      // Compile the fixture without executing guest top-level code.
      new Function(o.source);
      const app = Function(o.source.split("\n").slice(0, 3).join("\n") + "\nreturn APP;")();
      const r = { tag: app.tag, seam: withTestBudget(o.hostCall), disposed: false,
        call: async () => Uint8Array.of(app.tag), dispose() { r.disposed = true; } };
      records.push(r);
      if (control.hook) await control.hook(r);
      return r;
    }),
  });
  return { ...result, identity, store, records, control };
}
let passed = 0;
async function test(name, run) { await run(); passed++; console.log(`  OK ${name}`); }

await test("another author replaces a chat owner under a new label atomically, with that label's scopes", async () => {
  const n = await node();
  try {
    const old = await n.shell.install(bundle(alice, "chat", 50, {
      protocols: ["chat", "old-only"], services: ["chat-local"], guestRequires: ["fs", "identity"],
    }));
    old.fs.put("private", Uint8Array.of(42));
    const next = await n.shell.install(bundle(bob, "other-chat", 1, {
      protocols: ["chat"], services: ["chat-local", "new-only"], guestRequires: ["fs", "identity"],
    }), { replaces: "chat" });
    assert.equal(n.shell.resolve("chat"), "other-chat");
    assert.equal(n.shell.resolve("chat-local"), "other-chat");
    assert.equal(n.shell.resolve("old-only"), null);
    assert.equal(n.shell.resolve("new-only"), "other-chat");
    assert.equal(n.shell.uninstall("chat"), false);
    assert.equal(next.fs.get("private"), null);
    assert.deepEqual(old.fs.get("private"), Uint8Array.of(42));
    assert.notEqual(old.appScope, next.appScope);
    assert.equal(n.store.get(alice.id, "chat"), 50);
    assert.equal(n.store.get(bob.id, "other-chat"), 1);
    await assert.rejects(old.invoke(new Uint8Array()), /no longer loaded/);
    assert.equal(n.records[0].disposed, true);
    assert.deepEqual(await n.shell.call("chat-local", new Uint8Array()), Uint8Array.of(1));
  } finally { n.shell.close(); }
});

await test("another author keeping the label takes its data and signing scope, but not its history", async () => {
  const n = await node();
  const reach = { guestRequires: ["fs", "identity"] };
  try {
    const old = await n.shell.install(bundle(alice, "chat", 50, reach));
    old.fs.put("history", Uint8Array.of(42));
    const msg = Uint8Array.of(7, 7);
    const sig = await n.records[0].seam("identity/sign", msg);
    // One slot per label: a second author's `chat` installs only by replacing the current one.
    await assert.rejects(n.shell.install(bundle(bob, "chat", 1, reach)), /'chat' is already installed/);
    const next = await n.shell.install(bundle(bob, "chat", 1, reach), { replaces: "chat" });
    assert.equal(next.appScope, old.appScope);
    assert.deepEqual(next.fs.get("history"), Uint8Array.of(42));
    const verdict = await n.records[1].seam("identity/verify", concatBytes([n.identity.publicKey, sig, msg]));
    assert.equal(verdict[0], 1, "the new author's slot verifies what the old one signed");
    assert.equal(n.store.get(alice.id, "chat"), 50);
    assert.equal(n.store.get(bob.id, "chat"), 1);
  } finally { n.shell.close(); }
});

await test("a label stays its author's after uninstall and restart, and changes hands only through replaces", async () => {
  const reach = { guestRequires: ["fs"] };
  const n = await node();
  let saved;
  try {
    const old = await n.shell.install(bundle(alice, "chat", 1, reach));
    old.fs.put("history", Uint8Array.of(42));
    assert.equal(n.shell.uninstall("chat"), true);
    await assert.rejects(n.shell.install(bundle(bob, "chat", 1, reach)), /'chat' belongs to author [0-9a-f]{64}.*replaces: 'chat'/);
    assert.equal(n.records.length, 1, "an owned label is refused before realm construction");
    await n.shell.install(bundle(alice, "chat", 1, reach));
    assert.equal(n.shell.uninstall("chat"), true, "its owner installs it again freely");
    // Naming the label hands it over, data included, with nothing running under it.
    await assert.rejects(n.shell.install(bundle(bob, "chat", 1, reach), { replaces: "other" }), /not installed/);
    const next = await n.shell.install(bundle(bob, "chat", 1, reach), { replaces: "chat" });
    assert.deepEqual(next.fs.get("history"), Uint8Array.of(42));
    assert.equal(toHex(n.store.owner("chat")), toHex(bob.id));
    saved = n.store.serialize();
  } finally { n.shell.close(); }
  // A restart reads the owner back: the next process is no free-for-all.
  const again = await node({ store: new FreshnessMarks(saved) });
  try {
    await assert.rejects(again.shell.install(bundle(alice, "chat", 1, reach)), /belongs to author/);
    await again.shell.install(bundle(bob, "chat", 1, reach));
  } finally { again.shell.close(); }
});

await test("revocation leaves its labels owned, so a new key takes one through replaces", async () => {
  const n = await node();
  try {
    await n.shell.install(bundle(alice, "chat", 3));
    assert.deepEqual(n.shell.revoke(toHex(alice.id)), ["chat"]);
    await assert.rejects(n.shell.install(bundle(bob, "chat")), /belongs to author/);
    await n.shell.install(bundle(bob, "chat"), { replaces: "chat" });
    assert.equal(n.shell.resolve("chat"), null);
    assert.equal(toHex(n.store.owner("chat")), toHex(bob.id));
  } finally { n.shell.close(); }
});

await test("explicit replacement still asks app admission and enforces revocation and freshness", async () => {
  let allowed = true;
  const n = await node({ admit: () => allowed });
  try {
    const old = await n.shell.install(bundle(alice, "chat", 1, { services: ["chat"] }));
    allowed = false;
    await assert.rejects(n.shell.install(bundle(bob, "chat"), { replaces: "chat" }), /admission/);
    allowed = true;
    n.store.set(bob.id, "chat", 5);
    await assert.rejects(n.shell.install(bundle(bob, "chat", 4), { replaces: "chat" }), /downgrade/);
    n.store.revoke(bob.id);
    await assert.rejects(n.shell.install(bundle(bob, "chat", 6), { replaces: "chat" }), /revoked/);
    await assert.rejects(n.shell.install(bundle(carol, "chat"), { replaces: "absent" }), /not installed/);
    assert.equal(n.shell.resolve("chat"), "chat");
    assert.deepEqual(await old.invoke(new Uint8Array()), Uint8Array.of(1));
  } finally { n.shell.close(); }
});

await test("a replacement cannot take unrelated claims or merge two installed labels", async () => {
  const n = await node();
  try {
    await n.shell.install(bundle(alice, "chat", 1, { services: ["chat"] }));
    await n.shell.install(bundle(bob, "other", 1, { protocols: ["reserved-peer"], services: ["reserved"] }));
    for (const extra of [{ services: ["reserved"] }, { protocols: ["reserved-peer"] }])
      await assert.rejects(n.shell.install(bundle(carol, "candidate", 1, extra), { replaces: "chat" }), /already held/);
    await assert.rejects(n.shell.install(bundle(bob, "other", 2), { replaces: "chat" }), /is already installed/);
    assert.equal(n.records.length, 2, "known conflicts are refused before realm construction");
    assert.equal(n.shell.resolve("chat"), "chat");
    assert.equal(n.shell.resolve("reserved"), "other");
  } finally { n.shell.close(); }
});

await test("construction and persist failures retain the previous owner and candidate history", async () => {
  const flaky = { fail: false };
  const store = new FreshnessMarks(null, () => { if (flaky.fail) throw new Error("disk full"); });
  const n = await node({ store });
  try {
    await n.shell.install(bundle(alice, "chat", 1, { services: ["chat"] }));
    await assert.rejects(n.shell.install(bundle(bob, "chat", 1, { guestSource: "function {" }), { replaces: "chat" }));
    flaky.fail = true;
    await assert.rejects(n.shell.install(bundle(bob, "chat", 1, { services: ["chat"] }), { replaces: "chat" }), /disk full/);
    assert.equal(store.get(bob.id, "chat"), -Infinity);
    assert.equal(toHex(store.owner("chat")), toHex(alice.id), "a failed write leaves the label its owner's");
    assert.equal(n.shell.resolve("chat"), "chat");
    assert.equal(n.records[0].disposed, false);
    assert.equal(n.records[1].disposed, true);
    flaky.fail = false;
    await n.shell.install(bundle(bob, "chat", 1, { services: ["chat"] }), { replaces: "chat" });
  } finally { n.shell.close(); }
});

await test("stale replacement refuses concurrent replacement, update, uninstall, and close", async () => {
  for (const action of ["replace", "update", "uninstall", "close", "revoke-candidate", "claim-race"]) {
    const n = await node();
    let release, entered;
    const waiting = new Promise((r) => { entered = r; });
    const blocked = new Promise((r) => { release = r; });
    try {
      await n.shell.install(bundle(alice, "chat", 1, { services: ["chat"] }));
      n.control.hook = async () => { n.control.hook = null; entered(); await blocked; };
      const pending = n.shell.install(bundle(bob, "chat", 1, { services: ["chat", "contested"] }), { replaces: "chat" });
      const refused = assert.rejects(pending, /target changed|node is closed|revoked|already held/);
      await waiting;
      if (action === "replace") await n.shell.install(bundle(carol, "chat", 1, { services: ["chat"] }), { replaces: "chat" });
      if (action === "update") await n.shell.install(bundle(alice, "chat", 2, { services: ["chat"] }), { replaces: "chat" });
      if (action === "uninstall") n.shell.uninstall("chat");
      if (action === "close") n.shell.close();
      if (action === "revoke-candidate") n.shell.revoke(toHex(bob.id));
      if (action === "claim-race") await n.shell.install(bundle(carol, "neighbor", 1, { services: ["contested"] }));
      release();
      await refused;
      assert.equal(n.store.get(bob.id, "chat"), -Infinity, action);
      assert.equal(n.records[1].disposed, true, action);
    } finally { release?.(); n.shell.close(); }
  }
});

await test("cross-author replacement works at the slot ceiling", async () => {
  const n = await node();
  try {
    for (let i = 0; i < DEFAULT_MAX_APP_SLOTS; i++) await n.shell.install(bundle(alice, `app${i}`));
    await n.shell.install(bundle(bob, "replacement"), { replaces: "app0" });
    await assert.rejects(n.shell.install(bundle(carol, "overflow")), /max app slots|already holds/);
    assert.equal(n.shell.uninstall("app0"), false);
  } finally { n.shell.close(); }
});

await test("transport author can change only through replacement of its current owner", async () => {
  let allowed = true;
  const n = await node({ transport: { bundle: linkBundle(alice) }, admit: () => allowed });
  // Bob's transport under a label of its own, so what refuses it below is the binding
  // rule and not the label Alice's transport holds.
  const bobLink = (version = 1) => linkBundle(bob, version, { app: "bob-transport" });
  try {
    const standing = n.shell.resolve("_net");
    // The installed transport's label is taken like any other, so its next version
    // arrives by replacement; a different label requiring `link` is refused by the
    // binding rule, before it can contest the holder's service id.
    await assert.rejects(n.shell.install(linkBundle(alice, 2)), /is already installed/);
    await assert.rejects(n.shell.install(bobLink()), /claim 'link' is already held by 'transport'/);
    await n.shell.install(bundle(carol, "chat"));
    await assert.rejects(n.shell.install(bobLink(), { replaces: "chat" }), /claim 'link' is already held by 'transport'/);
    // Naming the holder hands over its slot; the predicate still decides the author.
    allowed = false;
    await assert.rejects(n.shell.install(bobLink(), { replaces: standing }), /admission/);
    allowed = true;
    await n.shell.install(bobLink(), { replaces: standing });
    assert.equal(n.shell.resolve("_net"), "bob-transport");
    assert.equal(n.shell.uninstall(standing), false);
    assert.equal(n.transport.available(), true);
    n.store.set(alice.id, "transport", 10);
    await assert.rejects(n.shell.install(linkBundle(alice, 9), { replaces: "bob-transport" }), /downgrade/);
    n.store.revoke(alice.id);
    await assert.rejects(n.shell.install(linkBundle(alice, 11), { replaces: "bob-transport" }), /revoked/);
    assert.equal(n.shell.resolve("_net"), "bob-transport");
    // A version that drops `link` is no back door either: the label is taken, so taking
    // it over needs the same explicit replacement as any other app.
    await assert.rejects(n.shell.install(bundle(bob, "bob-transport", 2)), /is already installed/);
    await n.shell.install(bundle(carol, "offline", 1, { services: ["offline"] }), { replaces: "bob-transport" });
    assert.equal(n.transport.available(), false, "dropping link releases the driver");
    assert.equal(n.shell.resolve("_net"), null);
  } finally { n.shell.close(); }
  const offline = await node();
  try {
    await offline.shell.install(bundle(alice, "chat"));
    await assert.rejects(offline.shell.install(bobLink(), { replaces: "chat" }), /an install replacing/);
  } finally { offline.shell.close(); }
});

await test("boot selection still rejects revoked, stale, and non-link transport bundles", async () => {
  const store = new FreshnessMarks();
  store.set(alice.id, "transport", 10);
  await assert.rejects(node({ store, transport: { bundle: linkBundle(alice, 9) } }), /downgrade/);
  store.revoke(alice.id);
  await assert.rejects(node({ store, transport: { bundle: linkBundle(alice, 11) } }), /revoked/);
  await assert.rejects(node({ transport: { bundle: bundle(bob, "ordinary") } }), /must require "link"/);
});

await test("boot selection takes the transport's label from its last author", async () => {
  const store = new FreshnessMarks();
  store.set(alice.id, "transport", 1);
  const n = await node({ store, transport: { bundle: linkBundle(bob) } });
  try {
    assert.equal(n.shell.resolve("_net"), "transport");
    assert.equal(toHex(store.owner("transport")), toHex(bob.id));
  } finally { n.shell.close(); }
});

console.log(`bundle replacement: ${passed} passed`);
