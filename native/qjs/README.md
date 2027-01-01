# qjs: in-repo QuickJS bridge

The **quickjs-ng** engine every realm runs on, on every target, and a thin Go↔wazero
bridge to it: objects, strings, ArrayBuffers, function callbacks, eval, invoke and the
job queue, the synchronous slice of the API the native loader uses to run the host
script, and nothing more.

## Files

- **`csrc/shim.c`** — the flat `QJS_*` ABI `qjs.go` and `value.go` drive, and the
  execution deadline `csrc/realm.c` builds the guest realm's budget on. The exports are an
  allowlist in `csrc/qjswasm.cmake`.
- **`csrc/deadline.patch`** — checks the deadline inside the built-ins, some operators and the compiler,
  whose loops the engine's own interrupt does not reach. Every `csrc/*.patch` is applied
  to the engine before the build.
- **`csrc/dispatch.patch`** — runs the bytecode loop as a `switch`: wasm has no indirect
  goto, so a computed one costs a table load on every opcode.
- **`csrc/normalize.patch`**: sorts a run of combining marks in linear time, where the
  engine's sort grew with its square and no deadline reached it.
- **`csrc/owner.patch`**: gives each promise reaction the owner that was current when it was
  registered, so `realm.c` knows whose job is next and stops at another invocation's, which
  the driver then enters under that one's deadline.
- **`csrc/realm.c`** — the realm ABI (`R_*`) a guest realm is driven through from
  JS over the engine table (`WASM/host/engine-realm.ts`): numbers and one exchange
  buffer only, with the per-call work (arming the deadline, draining jobs, the
  host-call ledger) compiled in rather than interpreted.
- **`qjs.wasm`** — the shim and the realm ABI linked against the engine, checked in
  (~786 KiB), so a clone builds with nothing but Go and Node. The host blob carries it
  (`WASM/scripts/build-host-blob.mjs`), and every target takes it from there.

`./build-qjs.sh` rebuilds it: fetches quickjs-ng at the commit pinned in the script,
applies the patches, compiles `csrc/` against it with wasi-sdk, and installs the
result over `qjs.wasm`. The engine is fetched rather than vendored — it is ~2 MB of
C, and a pinned SHA plus the patches say as much as a copy. Rebuilding is not part of
the Go build, and a change to `csrc/` is not live until you run it; `go test ./...`
from `native/` drives every export the bridge uses and is the check that it worked.

Every target runs this one build, so there is one engine version to move.

Upstream: https://github.com/quickjs-ng/quickjs (MIT)

## ABI

- A JSValue is one `uint64` (NaN boxing); a `*Value` wraps that handle.
- An export that answers an address and a length (`QJS_ToCString`, `QJS_GetBytes`)
  packs both into its `i64` as `(addr<<32 | len)`, so there is no result cell to free.
- The only host import is `env.callGo(ctx, this, argc, argv, id)`: a JS call to the Go
  function registered under `id`, which `QJS_NewFunction` stores on the engine function.
- `QJS_GetBytes` reads an ArrayBuffer's or a TypedArray's storage from the engine's own
  slots, never from properties: no JS runs, and an object that only looks like a view
  is refused.
- `QJS_Eval` answers the completion value as it stands — a promise is not awaited — and
  `QJS_RunJobs` drains the job queue. For a runtime created to track rejections,
  `QJS_RunJobs` also counts the promises still rejected with no handler once the queue
  is empty, and `QJS_TakeRejection` hands them over.
- An `R_*` entry that runs guest code takes its deadline in ns from now, `0` for none; the
  module resolves it against its own monotonic clock, so the host passes a duration and
  never has to share a clock origin. A negative one is grace for code whose time is up:
  that long, with every host call refused. The entry answers -1 when it ran past its
  deadline, from a flag the interrupt handler sets: an interrupt that lands in a
  promise-reaction job has its exception consumed by the job loop rather than returned to
  whoever pumped it.
- The module is a WASI reactor: `_initialize` runs once, at instantiation. Its shadow
  stack is 2 MiB, first in linear memory; the engine's own limit (its default, 1 MiB)
  throws well before the end of it.

## Scope

Synchronous only — every `QJS_*` call is a plain synchronous Go→wasm call, and the
native host builds everything async on top of it: a Go-owned event loop, timers and socket
delivery, in `../loop.go`. The bridge runs one `Runtime`, the trusted host realm (the
platform primitives plus the host script). Each zero-authority guest realm is another
instance of the same module on the engine table, driven through `R_*` from the host
script, and its only seam is `host.call`.

No realm reaches the host through the engine itself. The build links no quickjs-libc —
no std/os/bjson modules and none of their globals — and sets no module loader, so there
is nothing to import and no module name that resolves. The engine's WASI imports are
answered by `instantiateWASI` with stubs that refuse everything but `clock_time_get`,
which the engine's own clock reads, and `random_get`, which seeds its hash tables and
`Math.random` at construction (the engine creates no runtime without it).
`wasi_test.go` pins that nothing reaches another stub, and
`../guest_confinement_test.go` pins the missing globals and modules.
