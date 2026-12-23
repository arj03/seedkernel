// The `fs` store over raw files (§12.1): one flat file per key under a directory, the same
// on every target. A platform supplies only whole-file primitives (`RawFiles`); the key
// store above them (space accounting, crash-temp cleanup) is here.

import type { Fs, FsStat } from "./fs.js";
import { FS_AVAILABLE_UNKNOWN } from "./fs.js";
import { u8, type Bytes, type Maybe } from "../host/util.js";
import { DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES } from "../host/wasm-limits.js";

/** Whole files by path, as a platform offers them. Only reading a file's bytes may wait;
 *  everything else answers in the call, since the freshness marks are written inside
 *  install's commit window, which cannot await. */
export interface RawFiles {
  /** Create a directory and its parents. */
  mkdir(dir: string): void;
  /** A whole file, or `null` when it is absent. One larger than `maxBytes`, or one that
   *  cannot be read, throws or rejects. */
  read(path: string, maxBytes: number): Maybe<Bytes | null>;
  /** Up to `length` bytes of a file from `offset`, or `null` when it is absent. */
  readRange(path: string, offset: number, length: number): Maybe<Bytes | null>;
  /** Write a whole file atomically and readable by this user alone, through a sibling temp
   *  file whose name starts with `~`; a crash can leave that file behind. `durable` also
   *  flushes the file to disk before the rename and then, as best it can, the directory,
   *  so a power loss cannot undo the write; a failure past the rename does not throw, since
   *  the file is in place. For the operator's files (the key, the freshness marks, a
   *  staged host blob), where a lost write is a lost revocation or identity. The store's
   *  blocks skip it, since a lost block is fetched again. */
  write(path: string, bytes: Uint8Array, durable?: boolean): void;
  /** Add bytes to the end of a file, creating it readable by this user alone when absent.
   *  Only the new bytes are written, so a crash can leave part of them, but never changes
   *  what was there. */
  append(path: string, bytes: Uint8Array): void;
  /** false when there was nothing to remove. */
  remove(path: string): boolean;
  /** A regular file's size, or -1 when there is none. */
  size(path: string): number;
  /** The names in a directory, `\n`-joined. */
  list(dir: string): string;
  /** Free bytes on the directory's volume, or -1 when the platform cannot tell. */
  available(dir: string): number;
}

/** Files whose reads answer in the call too: every loader's own (host/abi.ts `PlatformFs`),
 *  and memory. */
export interface SyncRawFiles extends RawFiles {
  read(path: string, maxBytes: number): Bytes | null;
  readRange(path: string, offset: number, length: number): Bytes | null;
}

/** A read that fails, by throwing or rejecting, answers null, as an absent key does. */
function readOrNull(read: () => Maybe<Bytes | null>): Maybe<Uint8Array | null> {
  const out = (b: Bytes | null) => (b === null ? null : u8(b));
  try {
    const r = read();
    return r instanceof Promise ? r.then(out, () => null) : out(r);
  } catch { return null; }
}

/** Marks a platform's temp files; `~` is outside the key charset. */
const TMP_PREFIX = "~";

/** No value is larger than one fs/put can carry, so a bigger file planted in the store is
 *  never read into memory. */
const MAX_VALUE_BYTES = DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES;

export class FilesFs implements Fs {
  /** Bytes stored, -1 until the first scan. */
  private used = -1;

  constructor(private readonly files: RawFiles, private readonly dir: string) {}

  /** The directory, then one scan of it, before the first mutation or `stat`, which also
   *  reclaims the temp files a crash left behind. This instance assumes it is the only
   *  writer to its directory; reopen it to pick up outside changes. A failed scan is tried
   *  again on the next call. */
  private scan(): void {
    if (this.used >= 0) return;
    this.files.mkdir(this.dir);
    let used = 0;
    for (const n of this.names(true)) {
      if (n.startsWith(TMP_PREFIX)) this.files.remove(this.path(n));
      else used += Math.max(0, this.files.size(this.path(n)));
    }
    this.used = used;
  }

  /** Which keys are valid is `isSafeFsKey` (fs.ts), applied over every backend by
   *  `validatedFs`, and deliberately not duplicated here so targets cannot drift. This only
   *  adds containment: a key with a separator would escape `dir`. */
  private path(key: string): string {
    if (key === "" || key === "." || key === ".." || key.includes("/") || key.includes("\\")) {
      throw new Error(`fs: unsafe key ${JSON.stringify(key)}`);
    }
    return `${this.dir}/${key}`;
  }

  private names(withTemps = false): string[] {
    const s = this.files.list(this.dir);
    // An empty listing arrives as "", which must map to [], not split's [""].
    const names = s === "" ? [] : s.split("\n");
    return withTemps ? names : names.filter((n) => !n.startsWith(TMP_PREFIX));
  }

  get(key: string): Maybe<Uint8Array | null> {
    return readOrNull(() => this.files.read(this.path(key), MAX_VALUE_BYTES));
  }
  /** As `get`, a read that fails answers null. `length` is capped at what one call carries. */
  read(key: string, offset: number, length: number): Maybe<Uint8Array | null> {
    return readOrNull(() => this.files.readRange(this.path(key), offset, Math.min(length, MAX_VALUE_BYTES)));
  }
  put(key: string, bytes: Uint8Array): void {
    const path = this.path(key);
    this.scan();
    const old = Math.max(0, this.files.size(path));
    // Atomic but not fsynced: a lost block is re-fetched, a torn one would be served.
    this.files.write(path, bytes);
    this.used += bytes.byteLength - old;
  }
  /** A value grown past what get reads would be lost, so that append is refused. */
  append(key: string, bytes: Uint8Array): void {
    const path = this.path(key);
    this.scan();
    const old = Math.max(0, this.files.size(path));
    if (old + bytes.byteLength > MAX_VALUE_BYTES) throw new Error(`fs: ${key} would pass ${MAX_VALUE_BYTES} bytes`);
    this.files.append(path, bytes);
    this.used += bytes.byteLength;
  }
  size(key: string): number {
    try { return this.files.size(this.path(key)); } catch { return -1; }
  }
  list(prefix?: string): string[] {
    try {
      const names = this.names();
      return prefix ? names.filter((n) => n.startsWith(prefix)) : names;
    } catch { return []; }
  }
  delete(key: string): boolean {
    try {
      const path = this.path(key);
      this.scan();
      const old = Math.max(0, this.files.size(path));
      if (!this.files.remove(path)) return false;
      this.used -= old;
      return true;
    } catch { return false; }
  }
  stat(): FsStat {
    this.scan();
    const available = this.files.available(this.dir);
    return { used: this.used, available: available < 0 ? FS_AVAILABLE_UNKNOWN : available };
  }
}
