// `fs` (§12.1): raw bytes under an opaque flat key. Content addressing and quotas are
// app policy. Keys are filenames on both backends; the charset is in §12.2.
import { concatBytes, dec, EMPTY, ONE, ZERO, readU32BE, writeU32BE, type Parts } from "../host/util.js";
import { OpArgs } from "../host/op-frame.js";
import type { ServiceHandlers } from "../host/guest-seam.js";

export interface FsStat {
  /** Total bytes stored across all keys (best-effort). */
  used: number;
  /** Real free space where the platform exposes it, else `FS_AVAILABLE_UNKNOWN`. */
  available: number;
}

/** Sentinel when the backend cannot ask the OS for free space. */
export const FS_AVAILABLE_UNKNOWN = Number.MAX_SAFE_INTEGER;

/** A value now, or one to wait for. */
export type MaybePromise<T> = T | Promise<T>;

/** Storage seam. A backend answers in the call whenever it can, and a guest's `fs/*` call
 *  then answers in the frame that asked (guest-seam.ts). Only reading a value's bytes may
 *  wait, where the store keeps them out of reach (IndexedDB, fs-idb.ts). A failure throws. */
export interface Fs {
  get(key: string): MaybePromise<Uint8Array | null>;
  /** Up to `length` bytes of a value from `offset`: fewer at its end, none past it. Null
   *  if absent. */
  read(key: string, offset: number, length: number): MaybePromise<Uint8Array | null>;
  put(key: string, bytes: Uint8Array): void;
  /** Add bytes to the end of a value, creating it when absent. Not atomic: a crash can
   *  leave part of the new bytes at the end, but never changes the bytes already there. */
  append(key: string, bytes: Uint8Array): void;
  /** Byte length, or -1 if absent. Use `size >= 0` to test existence. */
  size(key: string): number;
  list(prefix?: string): string[];
  /** true if a value was removed, false if the key was already absent. */
  delete(key: string): boolean;
  stat(): FsStat;
}

/** A store whose reads answer in the call too, as memory and disk do. */
export interface SyncFs extends Fs {
  get(key: string): Uint8Array | null;
  read(key: string, offset: number, length: number): Uint8Array | null;
}

// The key charset is consensus (§12.2), applied once in shared code.

/** The key charset. Also the scope charset. */
const SAFE_CHARS = /^[A-Za-z0-9._-]+$/;

/** Windows device names. Refused on every OS so the key space does not depend on the host. */
const RESERVED_DEVICE_NAMES = new Set<string>(["CON", "PRN", "AUX", "NUL"]);
for (let i = 0; i <= 9; i++) { // COM0/LPT0 are reserved on current Windows too
  RESERVED_DEVICE_NAMES.add("COM" + i);
  RESERVED_DEVICE_NAMES.add("LPT" + i);
}

/** Windows ignores the extension, so the stem before the first `.` decides it:
 *  "NUL.txt" is still NUL. */
function isReservedDeviceName(key: string): boolean {
  const dot = key.indexOf(".");
  return RESERVED_DEVICE_NAMES.has((dot >= 0 ? key.slice(0, dot) : key).toUpperCase());
}

/** Whether `key` is representable on every backend. The bare dot names are excluded
 *  explicitly: they are directory references, not files. */
export function isSafeFsKey(key: string): boolean {
  return key !== "." && key !== ".." && SAFE_CHARS.test(key) && !isReservedDeviceName(key);
}

/** Whether `scope`, the host-derived prefix of an app's keys (`scopedFs`), is valid as
 *  the start of every key. Charset only: the bare-dot and device-name rules apply to whole
 *  names, not prefixes. */
export function isSafeFsScope(scope: string): boolean {
  return SAFE_CHARS.test(scope);
}

// One app's view of a backend (§12.2): the key rule, applied under that app's scope prefix.
// The rule itself is consensus; the host applies it over whatever backend the target
// supplies, so every host accepts the same keys and therefore stores and advertises the
// same contents.

/** Apply the key rule over a backend. Rejected keys throw; `list` and `stat` are exempt.
 *  Sits under `scopedFs` so the full `scope + key` is checked. */
export function validatedFs(inner: Fs): Fs {
  const check = (key: string): string => {
    if (!isSafeFsKey(key)) throw new Error(`fs: unsafe key ${JSON.stringify(key)}`);
    return key;
  };
  return {
    get: (key) => inner.get(check(key)),
    read: (key, offset, length) => inner.read(check(key), offset, length),
    put: (key, bytes) => inner.put(check(key), bytes),
    append: (key, bytes) => inner.append(check(key), bytes),
    size: (key) => inner.size(check(key)),
    list: (prefix) => inner.list(prefix),
    delete: (key) => inner.delete(check(key)),
    stat: () => inner.stat(),
  };
}

/** Scope a backend to one app's keyspace (§12.2). `scope` is `appScopeFor`'s
 *  fixed-length prefix. `stat()` is not scoped: it describes the physical backend. */
export function scopedFs(inner: Fs, scope: string): Fs {
  // Every key this app reaches starts with the scope, so check it once here. Charset
  // only (`isSafeFsScope`): the bare-dot and device-name rules apply to whole names, not
  // prefixes.
  if (!isSafeFsScope(scope)) throw new Error(`fs: unsafe scope ${JSON.stringify(scope)}`);
  const outward = (key: string): string => scope + key;
  return {
    get: (key) => inner.get(outward(key)),
    read: (key, offset, length) => inner.read(outward(key), offset, length),
    put: (key, bytes) => inner.put(outward(key), bytes),
    append: (key, bytes) => inner.append(outward(key), bytes),
    size: (key) => inner.size(outward(key)),
    // No prefix means everything in this scope. Keys come back with the scope stripped,
    // so the guest only sees names it chose.
    list: (prefix) => inner.list(outward(prefix ?? "")).map((k) => k.slice(scope.length)),
    delete: (key) => inner.delete(outward(key)),
    stat: () => inner.stat(),
  };
}

function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  writeU32BE(out, 0, Math.floor(value / 0x100000000));
  writeU32BE(out, 4, value >>> 0);
  return out;
}

/** fs/get's and fs/read's answer, [1][bytes] or [0]: inline when the store had the value. */
function found(v: MaybePromise<Uint8Array | null>): Parts | Promise<Uint8Array> {
  if (v instanceof Promise) return v.then((b) => (b ? concatBytes([ONE, b]) : ZERO));
  return v ? [ONE, v] : ZERO;
}

/** The `fs` handlers over one app's scoped view, answering when the store does. Views, not
 *  copies: the payload already belongs to this call, and backends copy (or write) before
 *  returning. */
export function fsService(fs: Fs): ServiceHandlers<"fs"> {
  // [klen u32][key][bytes ..], as fs/put and fs/append take it.
  const keyAndBytes = (payload: Uint8Array): [string, Uint8Array] => {
    const klen = readU32BE(payload, 0);
    return [dec.decode(payload.subarray(4, 4 + klen)), payload.subarray(4 + klen)];
  };
  return {
    "fs/get": (payload) => found(fs.get(dec.decode(payload))),
    // [offset u32][length u32][key ..] -> as fs/get
    "fs/read": (payload) => found(fs.read(dec.decode(payload.subarray(8)), readU32BE(payload, 0), readU32BE(payload, 4))),
    "fs/put": (payload) => { fs.put(...keyAndBytes(payload)); return EMPTY; },
    "fs/append": (payload) => { fs.append(...keyAndBytes(payload)); return EMPTY; },
    // -> [count u32]([len u32][key utf8])*
    "fs/list": (payload) => {
      const keys = fs.list(payload.length ? dec.decode(payload) : undefined);
      return keys.reduce((out, k) => out.text(k), new OpArgs().u32(keys.length)).build();
    },
    "fs/delete": (payload) => { fs.delete(dec.decode(payload)); return EMPTY; },
    // -> [size u32], all ones (-1) for absent.
    "fs/size": (payload) => new OpArgs().u32(fs.size(dec.decode(payload)) >>> 0).build(),
    "fs/stat": () => { const s = fs.stat(); return concatBytes([u64be(s.used), u64be(s.available)]); },
  };
}
