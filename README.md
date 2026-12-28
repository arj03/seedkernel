# seedkernel: a sandboxed host that grows from apps

Seedkernel runs signed apps in a sandbox, in browsers, on Node and as a single native executable of under 6 MiB. It gives them storage and authenticated, encrypted connections to peers.

An app is a JavaScript program, with WebAssembly modules if it needs them, that answers calls and reaches everything outside itself through one function. The host does only what an app cannot do for itself: check signatures, keep apps apart, and control access to storage, sockets and signing. Everything else is an app, shipped as a signed bundle, even the network protocol. A node can therefore change its handshake or framing by switching bundles, without a new host.

This is particularly useful for:

- **Running third-party code.** When installing an app, you control which authors are allowed and what each app can access. Apps run isolated from each other and without direct access to the host's file system, sockets or processes.

- **Distributing app updates as signed bundles.** An app is one file signed by an author. Updates travel over the same peer network as app data. Thus apps can be installed and updated without trusting the peer delivering the bundle.

- **Building peer applications on a shared runtime.** [seedstore](https://github.com/arj03/seedstore) is an example of a larger storage application, [seedrelay](https://github.com/arj03/seedrelay) is a relay running as an app and [seedshell](https://github.com/arj03/seedshell) is a browser runtime with several example applications.

**Build an app: [Writing bundles and clients](docs/CLIENT.md).** Apps range from small toy examples in seedshell to seedstore's storage orchestration at roughly a thousand lines. [The guide](docs/CLIENT.md#how-much-code) breaks that down and includes a runnable first bundle.

## What it costs

- **More machinery than you need** for an ordinary web app, a single-purpose server, or anything whose author and operator are the same party. A process boundary or a container is the cheaper answer there.
- **An app runs in a sandboxed JavaScript environment.** Applications can't reach Node APIs, the DOM or `fetch`, and work has to fit a per-app heap and time budget ([CLIENT](docs/CLIENT.md#add-only-the-interfaces-your-app-needs)).
- **You still write everything above the runtime.** Authorization rules, data model and persistence, user key management, and the whole UI. What Seedkernel saves you is the runtime and transport.

## Status

Beta: it works on all three targets, but the only apps exercising it are [seedstore](https://github.com/arj03/seedstore), [seedrelay](https://github.com/arj03/seedrelay) and those in [seedshell](https://github.com/arj03/seedshell). The API is not set in stone yet, but it is versioned and converging on a final model.

There has been no external audit, and no cryptographer has reviewed the design ([SECURITY §14.2](docs/SECURITY.md#142-post-quantum-exposure-and-remaining-limits)); the built post-quantum code has been checked for secret-dependent branches and memory access, but not independently reviewed. Treat the security properties as design intent, not as verified. Which roles are post-quantum, and why, is [below](#post-quantum-by-role).

## 1. The model

*Seedkernel* is the project; *the host* is the runtime it builds. The host admits *bundles*, each an app, and runs each in its own *slot*: the app's private code, state and storage. A bundle *claims* the protocol and service ids it answers, and the host routes requests to it by those ids. It reaches the host's facilities, its *host services*, only as granted.

```
+-------------------------+  +-------------------------+
| Application bundle      |  | Transport bundle        |
| JS guest + optional     |  | JS guest + private      |
| private WASM modules    |  | WASM modules            |
+-------------------------+  +-------------------------+
             ↕                            ↕
+------------------------------------------------------+
| Host                                                 |
| Admission, confinement, guest calls and routing      |
| Host services: raw I/O, storage, wakes and signing,  |
| each within its resource limits                      |
+------------------------------------------------------+
```

| Component | Role |
| --- | --- |
| **Host** | The runtime outside installed bundles: one signed host blob that a small fixed loader runs, natively or on Node, or that a page imports (§12.9). It verifies and admits bundles, builds their slots, confines execution, and routes calls. A bundle cannot verify its own admission or enforce its own confinement, so this is the host's job. |
| ↳ **Host services** | What a confined app cannot obtain for itself, the `HOST_SERVICES` set (§12.1): `identity` (signing with the node's identity, Ed25519 or hybrid with ML-DSA-65), `fs` (storage), `timer` (the guest's wake) and `link` (sockets). They move raw bytes under opaque link ids and storage keys, protect the key, and enforce limits on the resources they hold. A guest reaches only the services its signed manifest declares. |
| **Bundle** | The unit of installation (§12.4) and the app itself: a manifest, a guest JS program, optional WASM modules, and hybrid author signatures over the whole set. The host checks policy (§12.5), builds a private slot, and atomically replaces its claims. |
| ↳ **Guest** | The app's state and logic, in its own isolated JS environment (a *realm*) with no ambient authority (§12.2). Its interface is `host.call(name, …)` out and, in, an entrypoint per kind of caller: `onHost`, `onPeer` and `onApp`. Invocations are serialized per realm and bounded in heap, execution, and handoff time (§12.3). |
| ↳ **Modules** | The app's private library of restartable WASM transforms (§4), called by bare name through its guest. They have **no host imports** and no I/O, and their names are private to the slot (§3). |

The operator chooses which authors may install code and which host services they may receive; the host enforces those grants at admission and on every `host.call`. Application-level authorization and behaviour live in the bundles.

There is one app shape, one install path (§12.4) and one guest interface (§12.2). The transport uses them like any other app: it reaches sockets by name, and the host and every app reach it through a local service id (§12.10).

## What a guest looks like

A guest is plain JavaScript that defines an entrypoint for each kind of caller it takes. This one counts the host's invocations:

```js
let count = 0;
function onHost(body) {
  if (body.length !== 0) throw new Error("counter takes no payload");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, count = (count + 1) >>> 0);
  return out;
}
```

Each entrypoint answers with the bytes it returns. `onHost(body)` takes the host's calls, `onPeer(peer, body)` a peer's request under a protocol the bundle claims, and `onApp(app, body)` another app's call under a service it claims. A caller with no entrypoint is refused, so a guest never has to tell its callers apart.

A guest calls out with `await host.call(name, bytes)`. The name can be a host service method (`fs/get`) or another app's service id, both of which the manifest must declare. It can also be one of the bundle's own modules, by bare name, or a `crypto/*` transform, and these need no declaration.

A build step signs the guest into a bundle. Whoever embeds the host installs and invokes it through a *shell*: `bootShell` (§12.8) returns the `Shell` handle a client or the CLI uses to install, call, revoke and close. [CLIENT](docs/CLIENT.md#build-and-run-a-bundle) is the whole runnable program.

## How a request is routed

An incoming request crosses the host twice: the host reads bytes off a socket, the transport bundle decrypts them and names the sending peer, and the host routes them by protocol to the app's guest, whose answer returns the same way ([ARCHITECTURE](docs/ARCHITECTURE.md#overview) has the layers, [SECURITY §13](docs/SECURITY.md#13-end-to-end-worked-example) the full trace).

A manifest lists its **claims** as `protocols` for requests from peers and `services` for calls from co-resident guests and the host. Each id has one owner, and routing is one lookup (§12.10): the transport has already authenticated and decoded the frame, so the host needs no wire parser or per-message signature scheme of its own. A guest calls another app's service id the way it calls a host service, by naming it in `guest.requires`. A claim grants no authority, but it selects which admitted app receives decrypted input (§14).

Limits apply per request, not in total, so a peer that keeps sending can keep the node's CPU busy ([execution and resource limits](docs/GUEST.md#123-zero-authority-js-realms), [trust boundaries](docs/SECURITY.md#14-security-considerations)).

## What belongs in the host

The host writes bytes to a socket and decides which guest may use it; the transport bundle decides how to authenticate a peer and encrypt a message. The host stores bytes under opaque keys in a private namespace per app; the app defines its records, content hashes and encryption at rest. The host signs with the node's key, derived from a stored master seed, choosing the signing domain and the caller's scope without reading the payload. Because the host never interprets these bytes, bundles can change their wire and storage formats through a signed update while the host enforces the same boundaries. A bug in a bundle can't reach the host, the node key or another app's state, though one in the transport can expose the traffic it carries.

The host is one signed blob, and the loader that runs it is the only code fixed when a node is deployed. Bundles can be replaced within a running host; they cannot replace the host.

## The transport is a bundle

The handshake, framing, record encryption and link routing run in a signed bundle, admitted by the same install path as any other app. The shipped transport opens each link with a mutually-authenticated hybrid X25519 + ML-KEM-768 handshake that conceals both identities, then seals every frame under forward-secret AES-256-GCM keys, with the same protocol over TCP, WebSocket, WebRTC and UDP (QUIC) ([TRANSPORT](docs/TRANSPORT.md)). The node's signing key stays in the host.

This makes the **protocol replaceable without a fork**: a deployment changes its handshake, framing or dial policy by selecting a new transport bundle, and a running node can replace its transport atomically, even across authors. An upgrade is a **reconnect**: listeners stay, while links, session state and the address book go with the old transport (§12.10). The first transport ships inside the host blob; later versions arrive over the one already running. A node with no transport still runs apps, just without peers.

The transport holds sockets, session keys and plaintext, so it must be trusted with the traffic it handles. It is selected at boot or by explicitly replacing the current one; ordinary app installation cannot acquire `link` ([SECURITY §14](docs/SECURITY.md#14-security-considerations)).

## What runs today

- **Three targets, one implementation.** Seedkernel runs in the browser, on Node or as a single native binary, with the same admission and confinement on each. Node and native run the same host blob, a page imports the same host code, and guests run on the same QuickJS build everywhere, so nothing about the protocol is written twice ([one implementation, three targets](#one-implementation-three-targets)).
- **The native node is one file of 4.9 to 5.4 MiB.** A cgo-free, cross-compiled Go binary: a loader with a wasm engine, carrying the host blob it starts with. The wasm engine and the Go runtime are four fifths of it; the host blob, transport included, is 0.6 MiB gzipped (§10.2, [ARCHITECTURE §12.9](docs/ARCHITECTURE.md#129-loaders-and-the-host-blob)).
- **The host updates in place, by its operator.** On the native binary, `--stage-host` checks a newer host blob from the same author and saves it for the next start with `--listen` or `--relay`. That start tries it once and falls back to the previous host if it fails (§12.9).
- **The engine is fast enough for real storage.** In seedstore's tested network configurations, transfer rate and latency dominated, not the engine ([seedstore's performance notes](https://github.com/arj03/seedstore/blob/main/docs/PERFORMANCE.md)).
- **Code really does arrive only as a bundle.** [seedshell](https://github.com/arj03/seedshell)'s chat app installs its whole UI and logic at runtime.

## Download

Each [release](https://github.com/arj03/seedkernel/releases/latest) carries the native binary for Linux, macOS and Windows on amd64 and arm64, one self-contained file per target, with `SHA256SUMS` beside them. Each binary embeds the release's signed host blob (`host.skb.gz`, also attached), so it accepts host updates only from that release's host author (§12.9). Releases are signed by this host author:

```
4879eea43bdb3c5d934bf474ecbe2eaa03349bdc6f988410192e4fe1035dc3da
```

```sh
sha256sum -c --ignore-missing SHA256SUMS
chmod +x seedkernel-v0.5.1-linux-amd64
./seedkernel-v0.5.1-linux-amd64 --policy ./allowed-keys.json --bundle ./app.skb
```

`allowed-keys.json` lists the authors whose apps may be installed: `{ "authors": ["<64 hex author id>"] }`. Without `--policy`, every install is refused.

The binary is the native target only. Apps are signed bundles it runs unchanged: [seedstore](https://github.com/arj03/seedstore)'s `seedstore.skb` with `--bundle`, [seedrelay](https://github.com/arj03/seedrelay)'s `relay.skb` as the transport with `--transport`. For the browser, use the release's `host-web.skb`: it is signed by the seedkernel host author above, so pages that vendor it run the published host. Build your own from a checkout ([below](#build-this-repo)) only when developing locally or running under your own host author, since a checkout signs `build/host-web.skb` with its own key. [seedshell](https://github.com/arj03/seedshell) and the other repos depend on `seedkernel-wasm` from such a checkout.

The macOS and Windows binaries are not code-signed: on macOS clear the quarantine flag (`xattr -d com.apple.quarantine <file>`), and on Windows accept the SmartScreen prompt. The flags are in [the CLI section of CLIENT](docs/CLIENT.md#the-cli).

## Build this repo

```sh
cd WASM
npm install
npm run build    # ws.wasm + the transport bundle + the shared host
npm test         # the full suite
```

This repo is the runtime only. Apps live outside it and consume `seedkernel-wasm`: [seedstore](https://github.com/arj03/seedstore) (a P2P storage node) and [seedshell](https://github.com/arj03/seedshell) (browser and headless shells hosting apps, a chat app among them). `npm run build:browser` produces the browser artifacts they vendor. The relay they meet through is [seedrelay](https://github.com/arj03/seedrelay), a bundle a node runs as its transport.

## Post-quantum by role

A future quantum computer could break classical public-key cryptography. Where something must stay safe for years, Seedkernel uses classical and post-quantum cryptography together, so an attacker has to break both:

- **Traffic between peers** (X25519 + ML-KEM-768): it could otherwise be recorded now and decrypted later.
- **Bundle signatures** (Ed25519 + ML-DSA-65): a bundle signed today may still be installed years from now.
- **Records an app signs and keeps** (Ed25519 + ML-DSA-65, through `identity/sign-hybrid`): they may still be checked years from now.

Signatures that are checked right away use Ed25519 alone: peers proving who they are when they connect, and `identity/sign`. Forging one takes a quantum computer at that moment, and post-quantum signatures would add kilobytes to every handshake. TLS, Signal and OpenSSH make the same choice for connections. The full table and reasoning are in [SECURITY §14.1 and §14.2](docs/SECURITY.md#141-cryptographic-suites-and-update-boundaries).

## 10. Performance

The message path does no asymmetric cryptography: routing a frame is one AEAD open, one claim lookup and one guest invocation (§13). Public-key cryptography runs per link, in the handshake, and per bundle load, where one SHA-256 hash and both manifest signatures are checked (§12.4). The host's libsodium and ML-DSA-65 ship in the host blob and run on the platform's wasm engine on every target (§12.9); AES-256-GCM comes from the platform on every target, and so does SHA-256 where available; ML-KEM-768 and QUIC are the transport bundle's own modules.

Application throughput is the apps' to measure: seedstore keeps its figures in [its performance notes](https://github.com/arj03/seedstore/blob/main/docs/PERFORMANCE.md). The native target's `*_bench_test.go` benchmarks cover the host's hot paths.

Two of them track the bulk path a seedstore PUT takes, where seedstore's own figures are now bounded by seedstore's work rather than the host's: `BenchmarkNetUpload1M` sends 1 MiB over TCP and `BenchmarkUdpUpload1M` over QUIC, each answered by a 1-byte ack. Both nodes run in one process, so the time covers the sender's encryption and writes as well as the receiver's reads, decryption, reassembly and dispatch to the guest. On an AMD Ryzen 7 PRO 7840U on mains power, Linux under WSL2 (`go test -run '^$' -bench Upload1M` in `native/`), they take 4.5 ms (234 MB/s) and 9.2 ms (115 MB/s) per op.

### 10.2 Distribution Size

Native and Node:

| Component | Size |
|---|---|
| **Host blob** (`build/host.skb`), which the native and Node loaders run | 1.57&nbsp;MiB |
| of which the host script (`build/host.js`) | 149&nbsp;KiB |
| of which `qjs.wasm`, the realm engine, built for speed | 786&nbsp;KiB |
| of which `libsodium.wasm` | 278&nbsp;KiB |
| of which `mldsa65.wasm` | 16&nbsp;KiB |
| of which the transport bundle (`build/transport.skb`): its guest, `ws.wasm`, `mlkem768.wasm` (12 KiB) and `quic.wasm` (235 KiB) | 372&nbsp;KiB |
| **Native binary** per `GOOS`/`GOARCH`, built with `-tags wazero_nointerp,wazero_nodwarf -ldflags="-s -w"`; on linux/amd64: wazero with its compiler backend (~2.9 MiB), the Go runtime (~1.3 MiB), the host blob above, gzipped (~0.6 MiB), and the loader itself (~0.4 MiB) | 4.9&nbsp;to&nbsp;5.4&nbsp;MiB |

Browser:

| Component | Size |
|---|---|
| **Web host blob** (`build/host-web.skb`): no script, since a page imports the host, and a 109 KiB transport without the UDP paths or `quic.wasm` | 1.17&nbsp;MiB |
| Host modules a page imports beside it, minified (`build-min`) | ~151&nbsp;KiB |
| **Total browser deployment** | **~1.31&nbsp;MiB**<br>**(~520&nbsp;KiB&nbsp;gzipped)** |

## One implementation, three targets

All three targets share bundle admission, policy and routing, and run the same transport, built without UDP for browsers. Each target supplies only its own platform adapters. `npm run loc` in `WASM/` computes these figures and fails on drift.

| Code | What | LOC |
| --- | --- | --- |
| **Shared** (all three targets) | bundle format and admission, resource limits, the module ABI, the host blob, the guest interface and realm queue, node assembly and claim routing, guest realms, the host's crypto, the host's side of the platform ABI, the host services (`identity`, `timer`, `fs`, `link`), the CLI and its control endpoint (Node and native) | 3,817&nbsp;TS |
| **JS** (browser + Node) | the Node platform and loader, the browser platform, the WebAssembly engine table, sockets, the `fs` backend, worker-backed modules, entry points | 1,158&nbsp;TS |
| **Native** (Go) | the loader: QuickJS embedding, the event loop, the engine table over wazero, raw net, fs and UDP | 1,868&nbsp;Go |

The transport bundle sits outside these totals: 3,130 lines of `transport/src/*.js` plus its private modules `ws.wasm`, `mlkem768.wasm` and `quic.wasm` (ngtcp2).

## The rest of the spec

This file is §1 and §10; the rest lives in `docs/`, one file per reader. Section numbers are stable ids the source cites, global across the files, so a `(§X.Y)` reference resolves to exactly one of them wherever it sits, and an unused number stays unused. Three surfaces are exact, because something outside this codebase must match them byte for byte: the wire (TRANSPORT), bundle bytes (BUNDLE) and the guest and module ABI (GUEST, BUNDLE). Everything else is design, stated with its reason.

| Doc | Reader | Sections | Contents |
| --- | --- | --- | --- |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | everyone, read end to end | §2, §3, §5, §12, §12.6.2b, §16.1 | How the host is structured and why: messages, slots, names, the resource laws, host services, the transport's place, the node identity, loaders and the host blob, routing, and the host constants. |
| [BUNDLE](docs/BUNDLE.md) | bundle author, signer | §3.1, §4, §12.4, §12.5, §16 | The signed envelope and manifest, admission and revocation, atomic loading, and the WASM module ABI. |
| [GUEST](docs/GUEST.md) | guest author, transport author | §12.2, §12.3 | Every name a guest calls and its bytes, the host events, and the realm and its bounds. |
| [TRANSPORT](docs/TRANSPORT.md) | peer implementer | §12.6.1, §12.6.2, §12.6.3 | The shipped transport's wire: framing, the handshake, records, requests, secrets, relays, direct paths and QUIC, with limits and prior art. |
| [SECURITY](docs/SECURITY.md) | auditor | §13, §14 | A message traced through a node, the trust model, and the cryptography's post-quantum exposure. |
| [CLIENT](docs/CLIENT.md) | embedder, operator | §12.8 | A runnable first bundle, booting a node, the CLI, the entry points and the browser. |

To read the spec as one document: `cat README.md docs/{ARCHITECTURE,BUNDLE,GUEST,TRANSPORT,SECURITY,CLIENT}.md`.

## Background

This project was inspired by the [8k-demo](https://github.com/ssbc/8k-demo) P2P project built on top of secure scuttlebutt running in the browser. The goal was to strip it down to the bare essentials and make the host as small as possible, moving functionality into bundles to be distributed in whatever fashion.
