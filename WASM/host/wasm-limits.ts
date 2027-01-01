// Module memory bounds, read off the bytes before instantiation (§4.3). Linear memory and
// tables are both charged; an imported or shared one of either is refused. Compute is
// bounded at each target's engine.

/** WebAssembly linear-memory page size. Limits are declared in pages, budgets in bytes. */
export const WASM_PAGE_BYTES = 65536;

/** Host bytes charged per table element (§4.3), against the same budget as linear memory.
 *  Measured ~28 bytes per funcref on V8 and 8 in wazero; one conservative number for
 *  every target. */
export const WASM_TABLE_ELEMENT_BYTES = 32;

/** The `scratch` I/O region when a module declares no `scratchSize` (§4.1). The same on
 *  every target, or a module could load on one node and not another; Go receives it from
 *  the shim. */
export const DEFAULT_SCRATCH_SIZE = 0x20000; // 128 KB

/** Default heap cap for a guest realm (§12.3), equal to `DEFAULT_MAX_MODULE_MEMORY_BYTES`. */
export const DEFAULT_REALM_MEMORY_BYTES = 64 * 1024 * 1024;

/** Default budget per entrypoint invocation (§12.3): guest execution and the wall clock of
 *  every handoff it makes (queue wait, parked host calls, a deferred answer). */
export const DEFAULT_GUEST_DEADLINE_MS = 5000;

/** Unresolved `host.call`s one realm may hold. Each retains host-side state outside the
 *  guest heap, so fire-and-forget calls need a count bound as well as the byte bound below. */
export const DEFAULT_MAX_OUTSTANDING_HOST_CALLS = 1 << 8;

/** Copied input bytes retained by one realm's unresolved `host.call`s, so a stalled
 *  destination cannot turn a confined heap into unbounded host memory. */
export const DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES = 16 * 1024 * 1024;

/** Realms one node may hold. Every per-realm ceiling times this is the node-wide ceiling
 *  (measured in tests/verify-hardening.mjs, §12.3). Quotas are per realm instead of one
 *  shared pool, so a busy app cannot starve another. */
export const DEFAULT_MAX_APP_SLOTS = 8;

/** One realm's clock share for work it starts itself (wakes, §12.3), which could
 *  otherwise re-arm forever. Twice the slot count holds all of it to half a CPU in steady
 *  state. Work started by peers or the host is not paced. */
export const SELF_INITIATED_CLOCK_DIVISOR = 2 * DEFAULT_MAX_APP_SLOTS;

/** Ceiling on the declared memory plus tables of one bundle's modules together, checked
 *  at admission (§4.3). */
export const DEFAULT_MAX_MODULE_MEMORY_BYTES = 64 * 1024 * 1024; // 64 MiB

/** Modules per bundle, so zero-memory modules cannot make admission an unbounded walk. */
export const DEFAULT_MAX_BUNDLE_MODULES = 256;

interface Cursor { readonly b: Uint8Array; i: number; }

/** One byte, or a refusal at the end of the bytes. Every read goes through here, so a
 *  truncated module is refused wherever it ends. */
function readByte(c: Cursor): number {
  if (c.i >= c.b.length) throw new Error("wasm: truncated module");
  return c.b[c.i++];
}

/** LEB128 u32. Accumulated by multiplication because `<<` is 32-bit signed in JS and
 *  would turn a valid 5-byte length negative. */
function readVarU32(c: Cursor): number {
  let result = 0;
  for (let shift = 0; shift < 35; shift += 7) {
    const byte = readByte(c);
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return result;
  }
  throw new Error("wasm: LEB128 too long for a u32");
}

function readName(c: Cursor): string {
  const len = readVarU32(c);
  if (len > c.b.length - c.i) throw new Error("wasm: truncated module");
  return String.fromCharCode(...c.b.subarray(c.i, c.i += len));
}

/** The only imports a module may make, all functions: the inert runtime shims
 *  `moduleShims` answers (pure-module.ts), and the platform's AES and SHA-256 on the
 *  module's own memory (`host_crypto`), a platform capability (§4.2). Anything else, a WASI
 *  call or a memory, table or global included, is refused here. */
const MODULE_IMPORTS = new Set(["env.abort", "env.seed", "env.trace",
  "host_crypto.seal", "host_crypto.open", "host_crypto.block", "host_crypto.sha256"]);

/** A `limits` record's declared maximum. Only the has-maximum flag is accepted: shared
 *  (0x02) and 64-bit (0x04+) are outside the §4 contract, and an undeclared maximum cannot
 *  be imposed after instantiation. The initial size needs no check, since validation holds
 *  it to the maximum. */
function readMax(c: Cursor, what: "memory" | "table"): number {
  const flags = readByte(c);
  if (flags !== 0x01) {
    throw new Error(flags === 0x00
      ? `wasm: module declares a ${what} with no maximum — refused, since an embedder cannot bound its growth after instantiation (for memory, build with AssemblyScript's --maximumMemory)`
      : `wasm: unsupported ${what} limits flags 0x${flags.toString(16)} — refused (§4.3: a module's memory is private and 32-bit)`);
  }
  readVarU32(c);                                              // initial
  return readVarU32(c);
}

/** Skip one function type's parameters or results, each a number, a vector, or a plain
 *  `funcref` or `externref`. */
function skipValueTypes(c: Cursor): void {
  for (let n = readVarU32(c); n > 0; n--) {
    const t = readByte(c);
    if (!(t >= 0x7b && t <= 0x7f) && t !== 0x70 && t !== 0x6f) throw new Error(`wasm: unsupported value type 0x${t.toString(16)}`);
  }
}

/** The last section the contract has, the data count. Exceptions' tags come after it. */
const LAST_SECTION = 12;

/** Host bytes a module can make the host allocate by declaring them (§4.3): its linear
 *  memory and tables, at their declared maxima. Read off the bytes before instantiation.
 *  Throws when the module imports anything but `MODULE_IMPORTS`, declares more than one
 *  memory or any unbounded one, defines a struct or array type or an exception tag, whose
 *  objects an engine with a collector keeps outside both, or cannot be walked. */
export function moduleFootprintBytes(wasm: Uint8Array): number {
  if (!(wasm[0] === 0x00 && wasm[1] === 0x61 && wasm[2] === 0x73 && wasm[3] === 0x6d)) {
    throw new Error("wasm: bad magic (not a WebAssembly module)");
  }
  const c: Cursor = { b: wasm, i: 8 };
  let bytes = 0;
  while (c.i < wasm.length) {
    const id = readByte(c);
    const size = readVarU32(c);
    const end = c.i + size;
    if (id > LAST_SECTION) throw new Error(`wasm: unsupported section ${id}`);
    if (id === 1) {
      for (let k = readVarU32(c); k > 0; k--) {
        const form = readByte(c);
        if (form !== 0x60) throw new Error(`wasm: type 0x${form.toString(16)} is not a function's — refused (§4.3: nothing bounds what a struct or an array holds)`);
        skipValueTypes(c);
        skipValueTypes(c);
      }
    } else if (id === 2) {
      // Imports: the runtime shims and the platform's crypto, nothing else (§4.2).
      for (let k = readVarU32(c); k > 0; k--) {
        const name = readName(c) + "." + readName(c);
        if (readByte(c) !== 0x00 || !MODULE_IMPORTS.has(name)) {
          throw new Error(`wasm: module imports ${JSON.stringify(name)} — refused (§4.2: a module imports only ${[...MODULE_IMPORTS].join(", ")})`);
        }
        readVarU32(c);                                        // func: typeidx
      }
    } else if (id === 4) {
      // Tables: ordinary compiler output, so charged like pages rather than refused. Only
      // funcref and externref are accepted, since a misread table would go uncharged.
      for (let k = readVarU32(c); k > 0; k--) {
        const reftype = readByte(c);
        if (reftype !== 0x70 && reftype !== 0x6f) {
          throw new Error(`wasm: unsupported table element type 0x${reftype.toString(16)}`);
        }
        bytes += readMax(c, "table") * WASM_TABLE_ELEMENT_BYTES;
      }
    } else if (id === 5) {
      const count = readVarU32(c);
      if (count !== 1) throw new Error(`wasm: ${count} memories declared — a module declares exactly one (§4.1)`);
      bytes += readMax(c, "memory") * WASM_PAGE_BYTES;
    }
    // Skip to the section end, so an appended field cannot desynchronise the walk.
    c.i = end;
  }
  return bytes;
}
