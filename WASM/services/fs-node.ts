// Node's whole-file primitives (services/fs-files.ts `SyncRawFiles`), and the `fs` store over
// them (exported as `seedkernel-wasm/fs-node`). Synchronous, as every loader's files are:
// the Node platform's, the operator's and the loader's slots included.

import { randomBytes } from "node:crypto";
import { appendFileSync, closeSync, fstatSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, statfsSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

import { FilesFs, type SyncRawFiles } from "./fs-files.js";

/** Flush a file (opened for writing, as Windows needs) or a directory to disk. */
function flush(path: string, mode: "r+" | "r"): void {
  const fd = openSync(path, mode);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

/** The temp file an atomic write goes through before it is renamed over `path`: beside it,
 *  under the `~` that marks a platform's temp files. */
const tempBeside = (path: string): string =>
  join(dirname(path), `~${basename(path)}.${randomBytes(6).toString("hex")}`);

/** `fn` on `path` opened for reading, or null when there is no such file; every other
 *  failure throws. */
function withFile<T>(path: string, fn: (fd: number) => T): T | null {
  let fd: number;
  try { fd = openSync(path, "r"); } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw e;
  }
  try { return fn(fd); } finally { closeSync(fd); }
}

export const nodeRawFiles: SyncRawFiles = {
  mkdir(dir) { mkdirSync(dir, { recursive: true }); },
  read: (path, maxBytes) => withFile(path, (fd) => {
    if (fstatSync(fd).size > maxBytes) throw new Error(`fs: ${path} is larger than ${maxBytes} bytes`);
    const b = readFileSync(fd);
    // A plain Uint8Array view, so slice() copies (unlike Buffer's) without copying here.
    return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  }),
  readRange: (path, offset, length) => withFile(path, (fd) => {
    const out = new Uint8Array(Math.max(0, Math.min(length, fstatSync(fd).size - offset)));
    return out.subarray(0, readSync(fd, out, 0, out.length, offset));
  }),
  write(path, bytes, durable = false) {
    const tmp = tempBeside(path);
    try {
      writeFileSync(tmp, bytes, { mode: 0o600 });
      if (durable) flush(tmp, "r+");
      renameSync(tmp, path);
    } catch (err) {
      try { unlinkSync(tmp); } catch { /* never written */ }
      throw err;
    }
    // The rename is the directory's change, flushed as best it can be: the file is in place
    // whatever this answers, and Windows cannot open a directory to flush it.
    if (durable && process.platform !== "win32") {
      try { flush(dirname(path), "r"); } catch { /* the file stands */ }
    }
  },
  append(path, bytes) {
    appendFileSync(path, bytes, { mode: 0o600 });
  },
  remove(path) {
    try { unlinkSync(path); return true; } catch { return false; }
  },
  size(path) {
    try {
      const s = statSync(path);
      return s.isFile() ? s.size : -1;
    } catch { return -1; }
  },
  list(dir) {
    return readdirSync(dir, { withFileTypes: true }).filter((e) => !e.isDirectory()).map((e) => e.name).join("\n");
  },
  available(dir) {
    try { const s = statfsSync(dir); return s.bavail * s.bsize; } catch { return -1; }
  },
};

/** The `fs` store in a directory on Node. */
export class NodeFs extends FilesFs {
  constructor(dir: string) { super(nodeRawFiles, dir); }
}
