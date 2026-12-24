// The platform ABI (§12.9): the globals a loader installs before it evaluates the host
// script, and the entry the host script defines for the loader to call. Socket events
// arrive at the callbacks the host hands over (`install`, `bind`). Every member is a raw
// primitive; what a node makes of them is above the ABI, in the host
// script (platform.ts), which is the same on every target and carries its own crypto and
// realm engine. The native binary implements it in Go (native/), the Node loader with
// node:net, node:dgram and node:fs (loader-node.ts).
//
// A call a platform can only answer asynchronously (a socket bind, a file read) is typed
// `Maybe`, and the host script awaits every such call, so one host serves both kinds of
// loader. Timers are the standard setTimeout and clearTimeout.

import type { EngineImports } from "./engine-realm.js";
import type { SyncEngine } from "./sodium-engine.js";
import type { PureModuleLoader } from "./bundle.js";
import type { SyncRawFiles } from "../services/fs-files.js";
import type { RawDatagrams } from "../services/datagrams.js";
import type { Bytes, Lent, Maybe, Window } from "./util.js";

/** The ABI version a loader implements and the host script requires. */
export const PLATFORM_ABI = 6;

/** Where a node's store lives when `--dir` is omitted, on every target: the host's (cli.ts)
 *  and the native loader's host blobs beside it (native/main.go `hostDir`). */
export const DEFAULT_DIR = "./data";

/** Everything a loader installs: what the host script's entry reads, and the host's own
 *  part. */
export type PlatformBridge = BridgeEntry & HostBridge;

/** What the host itself takes (platform.ts): the process, and the engine (§12.9) and
 *  private modules (§4), which come in one of two pairs: `WholeEngine` (Node, the browser)
 *  or `EngineTable` (native). A page supplies only this. */
export type HostBridge = BridgeProcess & (WholeEngine | EngineTable);

/** What only the host script's entry reads (host-main.ts): the ABI version, checked where
 *  a loader meets the script, and the operator's console. */
interface BridgeEntry {
  /** The ABI version this loader implements (`PLATFORM_ABI`). */
  readonly abi: number;
  /** The first word of the console banner, which names the loader. */
  readonly banner: string;
  /** Process arguments after the program name, joined by NUL, which no argument holds. */
  argv(): string;
  /** One diagnostic line on stderr; stdout is the data channel. */
  log(line: string): void;
  /** Raw bytes on stdout. */
  stdout(bytes: Uint8Array): void;
  /** Raw bytes from stdin, or empty when nothing was piped in. */
  stdin(): Bytes;
  /** Keep a host blob, which the running host has checked (host-blob.ts
   *  `checkStagedHost`), as the one the next serving start tries (§12.9). Absent where the
   *  loader keeps no host blobs, so `--stage-host` is refused there. */
  stageHost?(blob: Uint8Array): void;
}

interface BridgeProcess {
  /** `n` bytes from the platform CSPRNG. */
  random(n: number): Bytes;
  /** AES-256-GCM: `pt` sealed under `key` (32 bytes) and `nonce` (12), answering
   *  ciphertext ‖ tag (16): the platform's own on every target, asynchronous where only
   *  WebCrypto has it. Each reads its arguments before it returns, even when it answers
   *  later: they may be views of a realm's memory that the next entry overwrites. */
  aesGcmSeal(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, pt: Uint8Array): Maybe<Bytes>;
  /** The plaintext of ciphertext ‖ tag, or null when the tag is wrong. */
  aesGcmOpen(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, ct: Uint8Array): Maybe<Bytes | null>;
  /** The same two with the answer written at `into`, exactly its size, where the platform
   *  lends (`EngineTable.engineLends`). `aesGcmOpenInto` answers whether the tag was right. */
  aesGcmSealInto?(key: Uint8Array, nonce: Uint8Array, ad: Window, pt: Window, into: Lent): void;
  aesGcmOpenInto?(key: Uint8Array, nonce: Uint8Array, ad: Window, ct: Window, into: Lent): boolean;
  /** SHA-256, natively. Optional: without it the host hashes with the blob's libsodium. */
  sha256?(msg: Window): Bytes;

  /** The running host blob (host-blob.ts), which carries the realm engine and the host's
   *  crypto. */
  hostBlob(): Bytes;
}

/** The platform's symmetric primitives, which the host's crypto passes on. */
export type Symmetric = Pick<BridgeProcess, "aesGcmSeal" | "aesGcmOpen" | "aesGcmSealInto" | "aesGcmOpenInto" | "sha256">;

/** The engine whole, from a loader that can hand the host script objects. It cannot end a
 *  synchronous wasm call at a deadline, so it runs each private module in an isolate of its
 *  own, whose calls answer asynchronously with the module's own time, billed to the caller. */
export interface WholeEngine {
  engine: SyncEngine;
  modules: PureModuleLoader;
}

/** The engine as a table of handles, from a loader that cannot hand the host script
 *  objects: a wasm instance from bytes, its import handlers by module and name as
 *  WebAssembly's importObject. Numbers cross as numbers, and only integral ones (an f64 is
 *  an id or a duration in ns), which is all a loader need carry; i64 does not cross. It can
 *  end a call at a deadline, so the host runs private modules on bounded instances, in the
 *  calling guest's segment (host/pure-module.ts). */
export interface EngineTable {
  /** A `bindDeadlineMs` (-1 for none) asks for a bounded instance; its instantiation runs
   *  under that deadline. */
  engineInstantiate(wasm: Uint8Array, imports: EngineImports, bindDeadlineMs?: number): number;
  /** An export's handle, for engineCall. */
  engineExport(id: number, name: string): number;
  /** Call an export with up to twelve numbers; any past its parameters are ignored. A trap
   *  throws. */
  engineCall(id: number, fn: number, ...args: number[]): number;
  /** `engineCall` on a bounded instance under a deadline in ms (-1 for none). Past it the
   *  instance is closed and the call answers `null`; a trap still throws. */
  engineCallBounded(id: number, fn: number, deadlineMs: number, ...args: number[]): number | null;
  /** Grow an instance's memory by `pages` of 64 KiB: its size in pages before, or -1 when
   *  it cannot grow. 0 pages reads the size. */
  engineGrow(id: number, pages: number): number;
  /** An exported global's value, or `null` when the instance exports none by that name. */
  engineGlobal(id: number, name: string): number | null;
  engineRead(id: number, ptr: number, len: number): Bytes;
  engineWrite(id: number, ptr: number, bytes: Window): void;
  /** Whether every call here that takes bytes also takes a `Lent` window (util.ts). */
  readonly engineLends?: boolean;
  /** Zero `len` bytes at `ptr`, in place. */
  engineFill(id: number, ptr: number, len: number): void;
  engineDispose(id: number): void;
}

/** Whole files by path: the node's store (services/fs-files.ts), and the operator's files
 *  (the key, the freshness marks and what the flags name, cli.ts). */
export type PlatformFs = SyncRawFiles;

/** Byte streams (§12.1). Reads arrive through `events.deliver`, one per `resume`. */
export interface PlatformNet {
  /** Host-owned socket settings, and the dispatchers socket events arrive through,
   *  installed once before any channel opens. */
  install(closeGraceMs: number, events: NetDispatchers): void;
  /** An outbound duplex (id never 0) that buffers sends until it connects. */
  connect(host: string, port: number): number;
  /** Bind a listener and answer its port; a failure throws the OS's reason. Accepts arrive
   *  through `events.accept`. */
  listen(host: string, port: number): Maybe<number>;
  /** A local socket at `path` only this user can reach (§12.8, the control endpoint): a
   *  Unix domain socket, owner-only. Answers a listener key below zero for
   *  `events.accept`. A stale socket is replaced; a live one throws. Optional. */
  listenLocal?(path: string): Maybe<number>;
  /** An outbound duplex to the local socket at `path`, as `connect`. */
  connectLocal?(path: string): number;
  send(id: number, bytes: Uint8Array): void;
  /** Bytes sent but not yet handed to the socket. */
  buffered(id: number): number;
  /** Allow the next read. */
  resume(id: number): void;
  /** A local close. A hard one never fires `events.closed`; a graceful one fires it once
   *  the socket is gone, which `closeGraceMs` bounds, and delivers nothing more. */
  close(id: number, graceful?: boolean): void;
  closeListeners(): void;
}

/** How a platform delivers socket events. */
export interface NetDispatchers {
  /** A socket read. */
  deliver(id: number, bytes: Bytes): void;
  /** A channel failed or closed remotely. */
  closed(id: number): void;
  /** A socket was accepted on listener `port`. */
  accept(port: number, id: number, remoteAddr: string): void;
}

/** Datagrams (§12.7), each socket's reads arriving at the `deliver` it was bound with. */
export type PlatformUdp = RawDatagrams;

/** What the host script defines for the loader to call. */
export interface PlatformDispatchers {
  /** Run the operator flow; answers whether the node is serving, and the loader keeps
   *  running while it is. */
  runMain(): Promise<boolean>;
}
