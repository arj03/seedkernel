// The browser's durable `fs` backend: files in IndexedDB, under the shared store
// (fs-files.ts). Only reading a file's bytes waits on IndexedDB. Everything else answers in
// the call from an index of names and sizes, loaded when the database opens, so memory holds
// names, not bytes.
//
// A file is fixed-size blocks, so a ranged read fetches only the blocks it covers, and a
// file has as many records as blocks however it was built. A write replaces the blocks; an
// append rewrites only the partly filled last block, read inside the change's own
// transaction, and adds the rest. Every change is in an IndexedDB transaction before it
// returns, one per task, and a crash loses at most the last tasks' changes, never part of
// one. IndexedDB runs transactions in the order they were made, so a read sees every change
// made before it. `flush()` waits for the changes to commit, as a page must before it
// reloads itself.
//
// One page writes a database at a time; the embedder holds it (a Web Lock, say), since a
// second writer would leave this one's index stale.

import type { RawFiles } from "./fs-files.js";
import { concatBytes, EMPTY } from "../host/util.js";

/** The most bytes a database holds. A write past it is refused in the call, where
 *  IndexedDB's own quota would only fail it later. */
export const DEFAULT_IDB_FS_MAX_BYTES = 256 * 1024 * 1024;
export const DEFAULT_IDB_FS_MAX_ENTRIES = 1 << 18;

/** A block's bytes: the most a ranged read fetches past what it asked for, twice over, and
 *  the most an append rewrites. */
const BLOCK = 64 * 1024;

/** Blocks under [path, n], and each file's size under path, read whole at open. */
const BLOCKS = "blocks", INDEX = "index";

/** Files in IndexedDB, with `flush()` for the changes still committing and `close()`. */
export interface IdbRawFiles extends RawFiles {
  flush(): Promise<void>;
  close(): void;
}

/** A file's last block as this transaction left it: number `block`, partly filled (or
 *  empty) with `bytes`, or `null` while it is read, with the appends that wait on it. */
interface Tail {
  block: number;
  bytes: Uint8Array | null;
  pending: Uint8Array[];
}

/** One task's transaction, and the tails its changes have touched. */
interface Batch {
  tx: IDBTransaction;
  tails: Map<string, Tail>;
}

const done = <T>(req: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });

/** Whether a transaction no longer takes requests, as it stops once its task ends. */
const finished = (e: unknown): boolean =>
  e instanceof DOMException && (e.name === "TransactionInactiveError" || e.name === "InvalidStateError");

const blocksOf = (path: string, first = 0, last = Infinity): IDBKeyRange =>
  IDBKeyRange.bound([path, first], [path, last]);

/** Store `parts`, joined, as blocks from number `first`, copying each byte once, and answer
 *  the tail they leave. */
function putBlocks(blocks: IDBObjectStore, path: string, first: number, parts: Uint8Array[]): Tail {
  let left = 0;
  for (const p of parts) left += p.length;
  let block = first, out = new Uint8Array(Math.min(BLOCK, left)), fill = 0;
  for (const p of parts) {
    for (let at = 0; at < p.length;) {
      const n = Math.min(out.length - fill, p.length - at);
      out.set(p.subarray(at, at + n), fill);
      fill += n;
      at += n;
      if (fill === BLOCK) {
        blocks.put(out, [path, block++]);
        left -= BLOCK;
        out = new Uint8Array(Math.min(BLOCK, left));
        fill = 0;
      }
    }
  }
  if (fill) blocks.put(out, [path, block]);
  return { block, bytes: out, pending: [] };
}

/** Open database `name` (made when absent) and read its index. `onError` hears a change
 *  IndexedDB did not commit; the index already counts it, so reopen the database to
 *  match it again. */
export async function idbRawFiles(name: string, {
  maxBytes = DEFAULT_IDB_FS_MAX_BYTES, maxEntries = DEFAULT_IDB_FS_MAX_ENTRIES,
  onError = (err: unknown) => console.error(`idb-fs ${name}:`, err),
} = {}): Promise<IdbRawFiles> {
  const open = indexedDB.open(name, 1);
  open.onupgradeneeded = () => {
    open.result.createObjectStore(BLOCKS);
    open.result.createObjectStore(INDEX);
  };
  const db = await done(open);
  const index = new Map<string, number>();
  {
    const store = db.transaction(INDEX, "readonly").objectStore(INDEX);
    const [keys, sizes] = await Promise.all([done(store.getAllKeys()), done(store.getAll())]);
    keys.forEach((k, i) => index.set(String(k), sizes[i] as number));
  }
  let used = 0;
  for (const size of index.values()) used += size;

  // This task's changes, and the commits still on their way.
  let batch: Batch | null = null;
  const commits = new Set<Promise<void>>();
  const begin = (): Batch => {
    const b: Batch = { tx: db.transaction([BLOCKS, INDEX], "readwrite"), tails: new Map() };
    const commit = new Promise<void>((resolve) => {
      b.tx.oncomplete = () => resolve();
      b.tx.onabort = () => { onError(b.tx.error); resolve(); };
    });
    commits.add(commit);
    // Once it commits, its tails are on disk and leave memory.
    void commit.then(() => {
      commits.delete(commit);
      if (batch === b) batch = null;
    });
    return b;
  };
  // Set a file's size (null: remove it), then apply the change to its blocks. The size goes
  // first, so a finished transaction refuses before the change touches a batch's tails.
  const change = (path: string, size: number | null, apply: (blocks: IDBObjectStore, b: Batch) => void): void => {
    const run = (b: Batch): void => {
      const idx = b.tx.objectStore(INDEX);
      if (size === null) idx.delete(path);
      else idx.put(size, path);
      apply(b.tx.objectStore(BLOCKS), b);
    };
    if (batch) {
      try {
        return run(batch);
      } catch (e) {
        if (!finished(e)) throw e;
      }
    }
    run(batch = begin());
  };
  // Blocks first..last of a file, joined.
  const load = (path: string, first: number, last: number): Promise<Uint8Array> => {
    // Later changes go in a later transaction, so this read cannot see them.
    batch = null;
    return done(db.transaction(BLOCKS, "readonly").objectStore(BLOCKS).getAll(blocksOf(path, first, last)))
      .then((parts) => concatBytes(parts as Uint8Array[]));
  };
  const admit = (path: string, grow: number): void => {
    if (!index.has(path) && index.size >= maxEntries) throw new Error(`idb-fs: entry quota exceeded (cap ${maxEntries})`);
    if (used + grow > maxBytes) throw new Error(`idb-fs: byte quota exceeded (cap ${maxBytes})`);
  };
  // Add `bytes` to a file of `size` bytes. Its last block is read only when it is partly
  // filled and no change in this transaction has said what it holds.
  const appendBlocks = (blocks: IDBObjectStore, b: Batch, path: string, size: number, bytes: Uint8Array): void => {
    let tail = b.tails.get(path);
    if (!tail) {
      tail = { block: Math.floor(size / BLOCK), bytes: size % BLOCK ? null : EMPTY, pending: [] };
      b.tails.set(path, tail);
      if (tail.bytes === null) {
        const reading = tail, req = blocks.get([path, reading.block]);
        req.onsuccess = () => {
          // A write or remove in this transaction replaced the file since.
          if (b.tails.get(path) !== reading) return;
          b.tails.set(path, putBlocks(blocks, path, reading.block, [req.result as Uint8Array, ...reading.pending]));
        };
      }
    }
    if (tail.bytes === null) {
      // The caller may reuse its buffer before the block arrives.
      tail.pending.push(bytes.slice());
      return;
    }
    b.tails.set(path, putBlocks(blocks, path, tail.block, [tail.bytes, bytes]));
  };

  return {
    mkdir() {},
    // An absent or empty file needs no read.
    read(path, max) {
      const size = index.get(path);
      if (size === undefined) return null;
      if (size > max) throw new Error(`idb-fs: ${path} is larger than ${max} bytes`);
      return size === 0 ? new Uint8Array(0) : load(path, 0, Infinity);
    },
    readRange(path, offset, length) {
      const size = index.get(path);
      if (size === undefined) return null;
      const end = Math.min(size, offset + length);
      if (offset >= end) return new Uint8Array(0);
      const first = Math.floor(offset / BLOCK);
      return load(path, first, Math.floor((end - 1) / BLOCK))
        .then((b) => b.subarray(offset - first * BLOCK, end - first * BLOCK));
    },
    write(path, bytes) {
      const old = index.get(path) ?? 0;
      admit(path, bytes.length - old);
      change(path, bytes.length, (blocks, b) => {
        blocks.delete(blocksOf(path));
        b.tails.set(path, putBlocks(blocks, path, 0, [bytes]));
      });
      index.set(path, bytes.length);
      used += bytes.length - old;
    },
    append(path, bytes) {
      const old = index.get(path) ?? 0;
      admit(path, bytes.length);
      change(path, old + bytes.length, (blocks, b) => appendBlocks(blocks, b, path, old, bytes));
      index.set(path, old + bytes.length);
      used += bytes.length;
    },
    remove(path) {
      const size = index.get(path);
      if (size === undefined) return false;
      change(path, null, (blocks, b) => {
        blocks.delete(blocksOf(path));
        b.tails.delete(path);
      });
      index.delete(path);
      used -= size;
      return true;
    },
    size: (path) => index.get(path) ?? -1,
    list: (dir) => [...index.keys()].filter((p) => p.startsWith(dir + "/")).map((p) => p.slice(dir.length + 1)).join("\n"),
    available: () => maxBytes - used,
    async flush() {
      while (commits.size) await Promise.all(commits);
    },
    close: () => db.close(),
  };
}

/** Delete database `name` and everything in it. */
export async function deleteIdbFiles(name: string): Promise<void> {
  await done(indexedDB.deleteDatabase(name));
}
