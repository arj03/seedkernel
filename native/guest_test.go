package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Initialization regressions run in a child process: without the source-evaluation guard,
// QuickJS holds the test thread forever and no in-process timeout can make progress.
func TestGuestRealmInitializationBudget(t *testing.T) {
	const marker = "SEEDKERNEL_TEST_GUEST_INIT_BUDGET"
	if os.Getenv(marker) == "1" {
		guestSeamRealm(t)
		if _, err := qc.Eval("build.js", `
			__buildGuestSeam([], null);
			globalThis.__src = "for (;;) {}";
		`); err != nil {
			t.Fatal("build seam:", err)
		}
		// callRealm appends its own call parens, so the expression must be a function that
		// awaits the realm. Passing createRealm({...}) directly would evaluate
		// createRealm({...})(), a TypeError that would pass this test without running the
		// source.
		if _, err := callRealm(`(async () => { await createRealm({ source: __src, hostCall: __guestSeam, deadlineMs: 100 }); })`, 3*time.Second); err == nil {
			t.Fatal("top-level guest loop unexpectedly completed")
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestRealmInitializationBudget$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("guest source evaluation wedged its host process: %v\n%s", ctx.Err(), out)
	}
	if err != nil {
		t.Fatalf("initialization budget probe failed: %v\n%s", err, out)
	}
}

// Guest source whose completion value is a never-settling promise must not wedge its host
// either. Eval returns the completion value as it is; an eval that waited on it would spin
// inside C, where the Budget interrupt never runs, since only the interpreter checks it.
// Runs in a child for the same reason as the test above: a regression cannot be timed out
// from inside the wedged process.
func TestGuestRealmPendingPromiseSourceDoesNotWedge(t *testing.T) {
	const marker = "SEEDKERNEL_TEST_GUEST_PENDING_PROMISE"
	if os.Getenv(marker) == "1" {
		guestSeamRealm(t)
		if _, err := qc.Eval("build.js", `
			__buildGuestSeam([], null);
			globalThis.__src = "new Promise(() => {})";
		`); err != nil {
			t.Fatal("build seam:", err)
		}
		// The IIFE is required: callRealm appends its own call parens.
		if _, err := callRealm(`(async () => { await createRealm({ source: __src, hostCall: __guestSeam, deadlineMs: 100 }); })`, 3*time.Second); err != nil {
			t.Fatal("top-level pending promise rejected realm construction:", err)
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestRealmPendingPromiseSourceDoesNotWedge$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("guest pending-promise source wedged its host process: %v\n%s", ctx.Err(), out)
	}
	if err != nil {
		t.Fatalf("pending-promise probe failed: %v\n%s", err, out)
	}
}

// A guest that swaps the preamble's entry points for getters that never return must not
// reach the host through them: read after the guest ran, one would spin outside the budget.
// In a child for the same reason as the tests above.
func TestGuestRealmEntryGettersNeverRun(t *testing.T) {
	const marker = "SEEDKERNEL_TEST_GUEST_ENTRY_GETTERS"
	if os.Getenv(marker) == "1" {
		guestSeamRealm(t)
		if _, err := qc.Eval("seam.js", `
			globalThis.__guestSeam = (name) => name === "fail"
			  ? Promise.reject(new Error("refused")) : Promise.resolve(new Uint8Array([7]));
		`); err != nil {
			t.Fatal("build seam:", err)
		}
		newTestRealmBudget(t, "{}", `
			for (const name of ["__start", "__settleHostCall"])
			  Object.defineProperty(globalThis, name, { get() { for (;;) {} } });
			async function onHost(arg) {
			  try { return await host.call(arg[arg.length - 1] === 1 ? "fail" : "park", new Uint8Array()); }
			  catch { return new Uint8Array([8]); }
			}
		`, 300)
		for _, c := range []struct{ arg, want byte }{{0, 7}, {1, 8}} {
			if out, err := realmCall("op", []byte{c.arg}); err != nil || !bytes.Equal(out, []byte{c.want}) {
				t.Fatalf("parked call %d: got %v, %v", c.arg, out, err)
			}
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestRealmEntryGettersNeverRun$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("a guest's getter wedged its host process: %v\n%s", ctx.Err(), out)
	}
	if err != nil {
		t.Fatalf("entry getter probe failed: %v\n%s", err, out)
	}
}

// The engine checks the deadline between a guest's steps, and csrc/deadline.patch inside the
// built-ins whose work has no bound: a length the guest made up, a near miss at every place
// of a long string, a big number multiplied over and over, an operator in a loop that reads
// a long string or lists or copies many items each time, and code to compile, where a name
// looks through every variable in scope, a parenthesis is read ahead to its end, an eval
// takes in every variable around it, and a jump made shorter moves all the code behind it.
// Each ends at the deadline, and the realm goes on. In a child for the same reason as the
// tests above.
func TestGuestRealmBuiltinsEndAtTheDeadline(t *testing.T) {
	const marker = "SEEDKERNEL_TEST_GUEST_BUILTINS"
	if os.Getenv(marker) == "1" {
		guestSeamRealm(t)
		if _, err := qc.Eval("seam.js", `globalThis.__guestSeam = () => new Uint8Array([7]);`); err != nil {
			t.Fatal("build seam:", err)
		}
		newTestRealmBudget(t, "{}", `
			const huge = { length: 2 ** 53 - 1 }, sparse = [];
			sparse.length = 7e6;
			const typed = Object.defineProperty(new Uint8Array(8), "length", { value: huge.length });
			const hay = "a".repeat(2e6), needle = "a".repeat(1e6) + "b", n = 1n << 30000n;
			const names = Array.from({ length: 2e4 }, (_, i) => "a" + i).join();
			const runs = [
			  () => [].reverse.call(huge),
			  () => [].concat({ ...huge, [Symbol.isConcatSpreadable]: true }),
			  () => [].fill.call(typed, 1),
			  () => hay.indexOf(needle),
			  () => hay.lastIndexOf(needle),
			  () => { for (;;) n * n; },
			  () => { for (;;) try { host.call("x", sparse); } catch {} },
			  () => { const digits = "1".repeat(2e7); for (;;) +digits; },
			  () => { const s = "a".repeat(1e6); for (;;) for (const k in s) break; },
			  () => { const a = new Array(1e6).fill(1); for (;;) { const [x, ...r] = a; } },
			  () => new Function("let " + names + ";" + "a0;".repeat(4e5)),
			  () => new Function("(".repeat(200) + "a,".repeat(1e6) + "a" + ")".repeat(200)),
			  () => new Function("let " + names + ";" + "() => eval('');".repeat(300)),
			  () => new Function("a", ("if (a) {" + "a;".repeat(40) + "}").repeat(2e4)),
			];
			function onHost(arg) {
			  const run = runs[arg[arg.length - 1]];
			  if (run) run();
			  return new Uint8Array([run ? 1 : 8]);
			}
		`, 200)
		for i := byte(0); ; i++ {
			out, err := realmCall("op", []byte{i})
			if bytes.Equal(out, []byte{8}) && err == nil {
				return
			}
			if err == nil || !strings.Contains(err.Error(), "deadline") {
				t.Fatalf("built-in %d: got %v, %v, want the deadline", i, out, err)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestRealmBuiltinsEndAtTheDeadline$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("a built-in ran past the deadline: %v %v\n%s", ctx.Err(), err, out)
	}
}

// A run of combining marks sorts in linear time (csrc/normalize.patch), and right: by class,
// each class in the order it came.
func TestGuestRealmNormalizesLongRuns(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("seam.js", `globalThis.__guestSeam = () => new Uint8Array([7]);`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", `
		const n = 1e5, above = "\u0301", also = "\u0300", below = "\u0316";
		function onHost() {
		  const got = ("e" + (above + below + also).repeat(n) + "x").normalize("NFD");
		  return Uint8Array.of(got === "e" + below.repeat(n) + (above + also).repeat(n) + "x" ? 1 : 0);
		}
	`)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if out, err := realmCall("op", nil); err != nil || !bytes.Equal(out, []byte{1}) {
		t.Fatalf("got %v, %v", out, err)
	}
}

// Sizes no program has a use for are refused outright: a regex this long backtracks for
// tens of seconds past a deadline, one operator on numbers this wide takes seconds, and a
// host.call name this long would leave the guest's heap before anyone looked it up.
func TestGuestRealmInsaneSizesAreRefused(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("seam.js", `globalThis.__guestSeam = () => new Uint8Array([7]);`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", `
		const said = (f) => { try { f(); return "ok"; } catch (e) { return e.name; } };
		function onHost() {
		  const all = [() => new RegExp("a".repeat(65537)), () => 1n << 70000n, () => 3n ** 60000n,
		    () => host.call("a".repeat(4096), new Uint8Array(0)), () => new RegExp("a".repeat(65536)), () => 1n << 60000n].map(said).join(" ");
		  return Uint8Array.from(all, (c) => c.charCodeAt(0));
		}
	`)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if out, err := realmCall("op", nil); err != nil || string(out) != "SyntaxError RangeError RangeError Error ok ok" {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestGuestRealmFailedConstructionClearsHostDeadlines(t *testing.T) {
	bootRealm(t)
	before := len(el.timers)
	if _, err := qc.Eval("failed-realm-fixture.js", `
		globalThis.__failedRealmSource = 'host.call("park", new Uint8Array()); throw new Error("init failed")';
		globalThis.__neverAnswer = () => new Promise(() => {});
	`); err != nil {
		t.Fatal("build failed-realm fixture:", err)
	}
	if _, err := callRealm(`createRealm({ source: __failedRealmSource,
		hostCall: __neverAnswer, deadlineMs: 10000 })`, 3*time.Second); err == nil {
		t.Fatal("failed realm construction unexpectedly completed")
	}
	if got := len(el.timers); got != before {
		t.Fatalf("failed realm construction left %d host deadline timer(s), want %d", got, before)
	}
}

func TestGuestRealmOutstandingHostCallsCapped(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `
		// A host operation that never settles retains every copied request unless the realm
		// refuses new calls at its shared per-realm limit.
		globalThis.__guestSeam = () => new Promise(() => {});
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function onHost() {
		  for (let i = 0; i < 10000; i++) host.call("hold", new Uint8Array([i & 255]));
		  return new Uint8Array();
		}
	`, 1000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if _, err := realmCall("flood", nil); err == nil {
		t.Fatal("a guest accumulated unbounded unresolved host calls")
	}
}

// A sparse array's length costs a guest nothing, so the table host.call and an answer read
// one into must not wrap in 32 bits: it would be a few bytes, written past for as long as
// the guest's elements last. The invocation fails, and the realm goes on.
func TestGuestRealmHugePartsArrayIsRefused(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("seam.js", `globalThis.__guestSeam = () => new Uint8Array([7]);`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", `
		const huge = [];
		huge.length = 2 ** 29 + 1;
		function onHost(arg) {
		  const which = arg[arg.length - 1];
		  return which === 0 ? host.call("x", huge) : which === 1 ? huge : new Uint8Array([8]);
		}
	`)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	for i, where := range []string{"host.call", "an answer"} {
		if out, err := realmCall("op", []byte{byte(i)}); err == nil {
			t.Fatalf("%s took a huge array: %v", where, out)
		}
	}
	if out, err := realmCall("op", []byte{2}); err != nil || !bytes.Equal(out, []byte{8}) {
		t.Fatalf("the realm did not go on: %v, %v", out, err)
	}
}

func TestGuestRealmOutstandingHostCallBytesCapped(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `
		globalThis.__heldHostCalls = 0;
		globalThis.__guestSeam = () => {
		  __heldHostCalls++;
		  return new Promise(() => {});
		};
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function onHost() {
		  const payload = new Uint8Array(2 * 1024 * 1024);
		  for (let i = 0; i < 9; i++) host.call("link/deliver", payload);
		  return new Uint8Array();
		}
	`, 1000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if _, err := realmCall("byte flood", nil); err == nil {
		t.Fatal("a guest accumulated unbounded unresolved host-call payload bytes")
	}
	if got := evalString(t, "String(__heldHostCalls)"); got != "8" {
		t.Fatalf("host received %s payloads, want exactly 8 before the 16 MiB byte cap", got)
	}
}

func TestGuestRealmHostCallBytesAreNameBlind(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `
		globalThis.__heldHostCalls = 0;
		globalThis.__guestSeam = () => {
		  __heldHostCalls++;
		  return new Promise(() => {});
		};
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function onHost() {
		  const payload = new Uint8Array(2 * 1024 * 1024);
		  for (let i = 0; i < 9; i++) host.call("send", payload);
		  return new Uint8Array();
		}
	`, 1000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if _, err := realmCall("ordinary flood", nil); err == nil {
		t.Fatal("an ordinary call name bypassed the universal host-call byte cap")
	}
	if got := evalString(t, "String(__heldHostCalls)"); got != "8" {
		t.Fatalf("host received %s payloads, want exactly 8 before name-blind admission refused the ninth", got)
	}
}

// TestEngineIDsAreMintedByTheirOwner checks the engine table's handle contract on the Go
// side: the map that owns instances also assigns their opaque ids, so callers cannot reuse
// or forge an id and one realm's engine can never silently replace another's.
func TestEngineIDsAreMintedByTheirOwner(t *testing.T) {
	bootRealm(t)
	const mk = `bridge.engineInstantiate(__qjs, { env: { callGo() {} }, realm: { hostCall() { return 0; }, callDone() {}, callFail() {} } })`
	if _, err := qc.Eval("mk.js", `globalThis.__qjs = new Uint8Array(__qjsWasm); globalThis.__engineIds = [`+mk+`, `+mk+`];`); err != nil {
		t.Fatalf("create engines: %v", err)
	}
	if got := evalString(t, "String(__engineIds[0] > 0 && __engineIds[1] > __engineIds[0])"); got != "true" {
		t.Fatalf("engine ids are not positive and strictly increasing: %s", got)
	}
	if got := evalString(t, "(() => { try { bridge.engineExport(__engineIds[1] + 1, 'R_Buf'); return 'accepted'; } catch (e) { return String(e.message); } })()"); got != "engine: no such instance" {
		t.Fatalf("a forged engine id was answered: %s", got)
	}
}

// TestGuestRealmCarriesModuleDeadline checks the native-only half of CallBudget: realm.c
// measures the running execution segment, so its remainder reaches the shared seam,
// which passes exactly that value to this slot's private module call.
func TestGuestRealmCarriesModuleDeadline(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("module-budget-seam.js", `
		globalThis.__seenModuleDeadline = -1;
		globalThis.__guestSeam = createGuestSeam({
		  sodium,
		  requires: [],
		  services: {},
		  callLocal: () => null,
		  modules: {
		    names: new Set(["probe"]),
		    call: (_name, _payload, deadlineMs) => {
		      globalThis.__seenModuleDeadline = deadlineMs;
		      return Promise.resolve({ bytes: new Uint8Array([9]), ms: 0 });
		    },
		  },
		});
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function onHost() { return host.call("probe", new Uint8Array()); }
	`, 250)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if got, err := realmCall("probe", nil); err != nil || !bytes.Equal(got, []byte{9}) {
		t.Fatalf("module probe = %v, err = %v", got, err)
	}
	deadline := evalString(t, "String(__seenModuleDeadline)")
	ms, err := strconv.ParseFloat(deadline, 64)
	if err != nil || ms <= 0 || ms > 250 {
		t.Fatalf("module deadline = %q ms, want the live remainder of a 250 ms segment", deadline)
	}
}

// A wake's clock pays for native guest execution on both sides of an await, but not for
// the wait itself. This checks the Go-to-TypeScript execution report and that the causal
// clock is restored while the settled host call's continuation runs.
func TestGuestRealmReportsCausalExecutionNotWait(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("causal-clock-seam.js", `
		globalThis.__guestSeam = () => new Promise((resolve) =>
		  setTimeout(() => resolve(new Uint8Array()), 150));
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		// Longer than a step of the clock, which on Windows can pass 10 ms.
		function burn() {
		  const until = Date.now() + 20;
		  while (Date.now() < until) {}
		}
		async function onHost() {
		  burn();
		  await host.call("pause", new Uint8Array());
		  burn();
		  return new Uint8Array([7]);
		}
	`, 1000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if _, err := qc.Eval("causal-clock-call.js", `
		globalThis.__causalMs = 0;
		globalThis.__causalSegments = 0;
		globalThis.__causalClock = { charge(ms) { __causalMs += ms; __causalSegments++; } };
		globalThis.__meteredRealmCall = (op, arg) => __realmCall(op, arg, __causalClock);
	`); err != nil {
		t.Fatal("install causal clock:", err)
	}
	started := time.Now()
	out, err := callRealm("__meteredRealmCall", 5*time.Second,
		qc.NewString("wait"), qc.NewArrayBuffer(nil))
	wall := time.Since(started)
	if err != nil || !bytes.Equal(out, []byte{7}) {
		t.Fatalf("metered call = %v, err = %v", out, err)
	}
	if got := evalString(t, "String(__causalSegments)"); got != "2" {
		t.Fatalf("causal execution segments = %s, want initial entry + resumed continuation", got)
	}
	charged, err := strconv.ParseFloat(evalString(t, "String(__causalMs)"), 64)
	if err != nil || charged < 30 {
		t.Fatalf("reported causal execution = %v ms, want the 20 ms burned on each side of the wait", charged)
	}
	if charged >= float64((wall-75*time.Millisecond).Nanoseconds())/1e6 {
		t.Fatalf("reported %.3fms execution across a %s call: the 150ms wait was charged", charged, wall)
	}
}

// rawRealm drives realm.c through the engine table directly, without the shared driver,
// so a test can make the calls the driver never makes. The guest records each settlement
// of its parked call in __got and answers it to a non-empty invocation.
const rawRealm = `
	globalThis.__raw = (() => {
	  const id = bridge.engineInstantiate(new Uint8Array(__qjsWasm), {
	    env: { callGo() { throw new Error("unserved"); } },
	    realm: {
	      hostCall: (callId) => { __raw.parked = callId; return 0; },
	      callDone: (_id, ptr, len) => { __raw.answer = new Uint8Array(bridge.engineRead(id, ptr, len)); },
	      callFail: (_id, ptr, len) => { __raw.failed = new Uint8Array(bridge.engineRead(id, ptr, len)); },
	    },
	  });
	  const call = (name, a, b, c, d, e) => bridge.engineCall(id, bridge.engineExport(id, name), a, b, c, d, e);
	  const stage = (text) => {
	    const bytes = new TextEncoder().encode(text);
	    bridge.engineWrite(id, call("R_Buf", bytes.length), bytes);
	    return bytes.length;
	  };
	  const raw = { parked: -1, call };
	  if (call("R_Init", 64 * 1024 * 1024, 4, 1024) !== 0) throw new Error("R_Init");
	  if (call("R_Eval", stage(guestPreamble()), 1, 0) !== 0) throw new Error("preamble");
	  if (call("R_Eval", stage('let got = 0; function onHost(b) { if (b.length) return new Uint8Array([got]); host.call("hold", new Uint8Array([1])).then(() => { got++; }); return new Uint8Array(); }'), 0, 0) !== 0) throw new Error("guest");
	  raw.got = () => { call("R_Invoke", 99, stage("\0".repeat(33) + "?"), 0); return raw.answer[0]; };
	  // [kind 0][zero caller 32] and no body: the host's call, as the shell frames one.
	  raw.hostEmpty = () => stage("\0".repeat(33));
	  return raw;
	})();
`

// A settlement of a call that is not parked, or of one already settled, changes nothing;
// the parked call still settles once.
func TestRealmStraySettleDoesNotConsumeParkedCall(t *testing.T) {
	bootRealm(t)
	evalString(t, rawRealm+`; __raw.call("R_Invoke", 1, __raw.hostEmpty(), 0); String(__raw.parked)`)
	steps := evalString(t, `[
	  __raw.call("R_Settle", __raw.parked + 1000, 1, 0, 0, 0), __raw.got(),
	  __raw.call("R_Settle", __raw.parked, 1, 0, 0, 0), __raw.got(),
	  __raw.call("R_Settle", __raw.parked, 1, 0, 0, 0), __raw.got(),
	].join(",")`)
	if steps != "0,0,0,1,0,1" {
		t.Fatalf("settle results and settlements seen = %s, want 0,0,0,1,0,1", steps)
	}
}

// TestGuestRealmCloseReleasesParkedCalls: disposing a realm with a call still parked frees
// its engine, ledger and all, and the answer that arrives afterwards is dropped. The guest
// that would have consumed it is gone, so nothing may hold the realm alive for it.
func TestGuestRealmCloseReleasesParkedCalls(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("park-close-seam.js", `
		globalThis.__guestSeam = () => new Promise((resolve) => { globalThis.__answerHeld = resolve; });
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	// The host's own crypto engines stand throughout; the realm adds one.
	standing := len(engines)
	newTestRealm(t, "{}", `
		function onHost() {
		  host.call("hold", new Uint8Array([1, 2, 3]));
		  return new Uint8Array();
		}
	`)
	if _, err := realmCall("park", nil); err != nil {
		t.Fatal("park host call:", err)
	}
	if len(engines) != standing+1 {
		t.Fatalf("live engines = %d, want the realm's one beside %d", len(engines), standing)
	}
	if _, err := qc.Eval("dispose.js", `__realm.dispose()`); err != nil {
		t.Fatal("dispose:", err)
	}
	if len(engines) != standing {
		t.Fatalf("dispose left %d engines, want %d", len(engines), standing)
	}
	awaitOK(t, "late answer", `(async () => { __answerHeld(new Uint8Array([9])); await null; return new Uint8Array(); })()`, 2*time.Second)
	if el.err != nil {
		t.Fatalf("a late answer to a disposed realm failed the loop: %v", el.err)
	}
}

// A confined guest realm runs an app's entrypoint over the single host.call seam, reaching
// only its declared requires. This runs a content-addressed put/get guest end to end, and
// checks the realm has no authority: the host services are not reachable as globals.

// A minimal content-addressed store guest, the essence of seedstore's local path:
// put hashes the data (crypto/sha256, by name) and stores it under that id
// (fs/put); get fetches by id (fs/get). `probe` reports any leaked host globals. One
// entrypoint, and the ops are the guest's own framing, as the host hands it to onHost.
const storeGuestSource = `
function hex(u8) { let s = ""; for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0"); return s; }
function ascii(s) { const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; }
function fsPutArg(key, bytes) {
  const k = ascii(key);
  const out = new Uint8Array(4 + k.length + bytes.length);
  out[0] = (k.length >>> 24) & 255; out[1] = (k.length >>> 16) & 255;
  out[2] = (k.length >>> 8) & 255;  out[3] = k.length & 255;
  out.set(k, 4); out.set(bytes, 4 + k.length);
  return out;
}
function onHost(arg) {
  const n = arg[0];
  let op = "";
  for (let i = 0; i < n; i++) op += String.fromCharCode(arg[1 + i]);
  const data = arg.subarray(1 + n);
  if (op === "put") {
    // A primitive is reached by name under crypto/, not by op number, and answers a
    // Promise like every name.
    return host.call("crypto/sha256", data).then((id) =>
      host.call("fs/put", fsPutArg(hex(id), data)).then(() => id));
  }
  if (op === "get") {
    return host.call("fs/get", ascii(hex(data))).then((r) => {
      if (r.length < 1 || r[0] !== 1) throw new Error("not found");
      return r.slice(1);
    });
  }
  if (op === "probe") {
    const names = ["sodium", "fs", "__net", "__guestSeam", "__callSeam", "bridge", "bootShell", "process"];
    const leaked = names.filter((n) => typeof globalThis[n] !== "undefined");
    return ascii(leaked.join(","));
  }
  return new Uint8Array(0);
}
`

func TestGuestPutGetAndConfinement(t *testing.T) {
	guestSeamRealm(t)

	// Host realm: build the guest seam with `fs` declared (no link).
	if _, err := qc.Eval("build.js", `
		__buildGuestSeam(["fs"], null);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", storeGuestSource)

	// put returns the content id (32-byte hash).
	data := []byte("hello, confined world — stored by content id")
	id, err := realmCall("put", data)
	if err != nil {
		t.Fatal("put:", err)
	}
	if len(id) != 32 {
		t.Fatalf("put returned id of %d bytes, want a 32-byte hash", len(id))
	}

	// get(id) returns the original bytes (showing it stored under the content id).
	got, err := realmCall("get", id)
	if err != nil {
		t.Fatal("get:", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("get = %q, want %q", got, data)
	}

	// get of an unknown id rejects (the guest throws "not found").
	if _, err := realmCall("get", make([]byte, 32)); err == nil {
		t.Fatal("get of an absent id should have failed")
	}

	// Confinement: none of the host services are reachable by name in the realm.
	leaked, err := realmCall("probe", nil)
	if err != nil {
		t.Fatal("probe:", err)
	}
	if len(leaked) != 0 {
		t.Fatalf("guest realm leaked host globals: %s", leaked)
	}
}

// The realm's heap cap is a confinement property, not a tuning knob: an admitted guest
// that runs away must exhaust its own realm, not the host, including on the request path a
// remote peer drives. Checked on the real createRealm path, since the cap can only be set
// at runtime creation and is easy to lose there. The small allocation is the control.
func TestGuestRealmHeapCapped(t *testing.T) {
	guestSeamRealm(t)

	if _, err := qc.Eval("build.js", `
		__buildGuestSeam([], null);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	// Twice the shared 64 MiB default (host/wasm-limits.ts DEFAULT_REALM_MEMORY_BYTES,
	// passed by the shim); Go has no constant of its own.
	src := fmt.Sprintf(`
		function onHost(arg) {
		  const n = arg[0];
		  let op = "";
		  for (let i = 0; i < n; i++) op += String.fromCharCode(arg[1 + i]);
		  if (op === "ok") return new Uint8Array(1 << 20);   // well under the cap
		  return new Uint8Array(%d);                        // twice the cap
		}
	`, 2*(64<<20))
	newTestRealm(t, "{}", src)

	out, err := realmCall("ok", nil)
	if err != nil {
		t.Fatal("guest refused a 1 MiB allocation under its cap:", err)
	}
	if len(out) != 1<<20 {
		t.Fatalf("guest returned %d bytes, want %d", len(out), 1<<20)
	}

	if _, err := realmCall("hog", nil); err == nil {
		t.Fatal("guest allocated past its heap cap — the realm is not confined")
	}
}

// A guest that never yields is stopped by its execution budget (§12.3).
//
// QuickJS's own interrupt, armed by the realm on every entry (realm.c), as on the JS
// targets: the overrun is a throw, the caller gets an error, and the realm is still usable.
// A guest that spends its allowance fails one invocation, not the whole app.
//
// The trivial call before is the control; the trivial call after is what is tested.
func TestGuestRealmExecutionBudget(t *testing.T) {
	guestSeamRealm(t)

	if _, err := qc.Eval("build.js", `
		__buildGuestSeam([], null);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function onHost(arg) {
		  const n = arg[0];
		  let op = "";
		  for (let i = 0; i < n; i++) op += String.fromCharCode(arg[1 + i]);
		  if (op === "ok") return new Uint8Array([7]);
		  for (;;) {}
		}
	`, 300)

	out, err := realmCall("ok", nil)
	if err != nil || len(out) != 1 || out[0] != 7 {
		t.Fatalf("a bounded realm refused a trivial call: %v %v", out, err)
	}

	start := time.Now()
	if _, err := realmCall("spin", nil); err == nil {
		t.Fatal("a spinning guest was not interrupted")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("interrupted after %s, want near the 300ms budget", d)
	}

	out, err = realmCall("ok", nil)
	if err != nil || len(out) != 1 || out[0] != 7 {
		t.Fatalf("a realm that overran its budget must survive it: %v %v", out, err)
	}
}

// A realm interrupted mid-flight must settle the calls it still owes, not leave them
// hanging.
//
// The dangerous case is an entrypoint that waits on a host call and then burns its budget
// in the continuation: the interrupt lands inside R_Settle, after the initiator's promise
// reached the shell but before anything settled it. A realm that just stopped answering
// would hang the node instead of failing, which is worse, since the caller cannot retry,
// time out, or tell anything went wrong.
func TestGuestRealmBudgetSettlesInflightCall(t *testing.T) {
	guestSeamRealm(t)

	// A stub claimant is enough: a cross-realm call only needs a promise that settles on
	// the loop, and it keeps the interrupt (not a socket) as the only variable.
	if _, err := qc.Eval("setup.js", `
		globalThis.__peer = toHex(sodium.crypto_sign_keypair().publicKey);
		__buildGuestSeam(["_net"],
			async () => new Uint8Array([9]));
	`); err != nil {
		t.Fatal("setup:", err)
	}

	newTestRealmBudget(t, fmt.Sprintf(`{"peer":%q}`, mustEvalString(t, qc, `__peer`)), `
		async function onHost() {
		  // the mock builds this guest's op framing; the local op is "park"
		  await host.call("_net", new Uint8Array(0));
		  for (;;) {}                 // burn the budget in the continuation
		}
	`, 300)

	start := time.Now()
	if _, err := realmCall("park", nil); err == nil {
		t.Fatal("a guest that spun in its continuation was not stopped")
	}
	// The harness gives up at 30s. Anything near that means the call was left hanging
	// instead of settled.
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("in-flight call was stranded for %s, not settled with an error", d)
	}
}

// The budget also covers continuations the realm pump runs directly. A plain `await` (no
// host.call) resumes through that pump, not settleHostCall; if the pump were unbudgeted,
// one `await Promise.resolve()` would allow an unbounded loop, since only the segment
// before the await would be budgeted.
//
// Runs on the test goroutine, not a helper one: qjs contexts are not goroutine-safe, and
// the loop must be driven by whoever is waiting on it.
func TestGuestRealmBudgetCoversPumpedContinuations(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `
		__buildGuestSeam([], null);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		async function onHost() {
		  await Promise.resolve();   // resumes via the realm pump, not settleHostCall
			for (;;) {}
		}
	`, 300)

	start := time.Now()
	if _, err := realmCall("park", nil); err == nil {
		t.Fatal("a guest spinning in a pumped continuation was not stopped")
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("caller stranded for %s rather than settled with an error", d)
	}
}

// A deferred invocation hands the realm to the next entry and nothing else: `__deferred`
// "transfers queue occupancy and never time custody" (§12.2). A host call that settles
// after another invocation has entered must resume under, and can only fail, the
// invocation that made it; otherwise it borrows the later entry's remainder, and one
// overrun fails every waiting caller. realm-guest.test.mjs (testDeferredKeepsItsDeadline)
// runs the same scenario on the JS targets.
func TestGuestRealmDeferredKeepsItsDeadline(t *testing.T) {
	guestSeamRealm(t)
	// `park` waits until the harness settles it by tag; `remaining` records the remainder
	// the realm handed it.
	if _, err := qc.Eval("parking-seam.js", `
		globalThis.__parked = new Map();
		globalThis.__remaining = new Map();
		globalThis.__guestSeam = (name, tag, budget) => {
		  if (name === "remaining") {
		    __remaining.set(tag[0], budget.remainingMs);
		    return Promise.resolve(tag);
		  }
		  return new Promise((resolve, reject) => __parked.set(tag[0], { resolve, reject }));
		};
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		async function onHost(tag) {
		  globalThis.__deferred = true;
		  try { await host.call("park", tag); } catch {}
		  await host.call("remaining", tag);
		  if (tag[0] === 1) for (;;) {}
		  return tag;
		}
	`, 5000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	// Invocation 1 (1 s) waits, then 2 (the realm's 5 s) enters and waits behind it. 1 is
	// resumed by a rejection and 2 by an answer, so both settlement paths are covered.
	if _, err := callRealm(`(async () => {
		const outcome = (call) => call.then(() => "answered", (e) => e.message);
		const short = outcome(__realm.call(Uint8Array.of(1), 1000));
		const long = outcome(__realm.call(Uint8Array.of(2)));
		while (__parked.size < 2) await new Promise((r) => setTimeout(r, 0));
		__parked.get(1).reject(new Error("refused"));
		if (await short === "answered") throw new Error("the resumed spin was not interrupted");
		if (!(__remaining.get(1) <= 1000))
		  throw new Error("invocation 1 resumed under the later entry's deadline: " + __remaining.get(1) + " ms left");
		__parked.get(2).resolve(new Uint8Array());
		const survivor = await long;
		if (survivor !== "answered") throw new Error("the interrupt failed invocation 2 too: " + survivor);
		if (!(__remaining.get(2) > 1000))
		  throw new Error("invocation 2 lost its own remainder: " + __remaining.get(2) + " ms left");
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// A promise one invocation settles resumes the others that await it inside that entry, each
// under its own deadline (§12.3), and an interrupt fails only the one whose time ran out.
// realm-guest.test.mjs (testWaiterKeepsItsOwnClock) runs the same scenario on the JS targets.
func TestGuestRealmWaiterKeepsItsOwnClock(t *testing.T) {
	guestSeamRealm(t)
	// `park` waits until the harness settles it by tag; `remaining` records the remainder
	// the realm handed it.
	if _, err := qc.Eval("parking-seam.js", `
		globalThis.__parked = new Map();
		globalThis.__remaining = new Map();
		globalThis.__guestSeam = (name, tag, budget) => {
		  if (name === "remaining") {
		    __remaining.set(tag[0], budget.remainingMs);
		    return Promise.resolve(tag);
		  }
		  return new Promise((resolve) => __parked.set(tag[0], resolve));
		};
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	// 1 opens the gate the others wait at; 2 goes on from there, 3 spins, and 4 only parks.
	newTestRealmBudget(t, "{}", `
		let open;
		const gate = new Promise((r) => { open = r; });
		async function onHost(tag) {
		  globalThis.__deferred = true;
		  if (tag[0] === 1 || tag[0] === 4) await host.call("park", tag);
		  if (tag[0] === 1) open(); else if (tag[0] !== 4) await gate;
		  if (tag[0] === 2) await host.call("remaining", tag);
		  if (tag[0] === 3) for (;;) {}
		  return tag;
		}
	`, 5000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		const outcome = (n, ms) => __realm.call(Uint8Array.of(n), ms).then(() => "answered", (e) => e.message);
		const [settler, waiter, spinner, bystander] = [outcome(1, 1000), outcome(2), outcome(3, 300), outcome(4)];
		while (__parked.size < 2) await new Promise((r) => setTimeout(r, 0));
		__parked.get(1)(new Uint8Array());
		if (!/deadline/.test(await spinner)) throw new Error("the spin was not interrupted");
		__parked.get(4)(new Uint8Array());
		const others = [await settler, await waiter, await bystander].join();
		if (others !== "answered,answered,answered") throw new Error("the interrupt failed another invocation: " + others);
		if (!(__remaining.get(2) > 1000))
		  throw new Error("the waiter ran on the settler's clock: " + __remaining.get(2) + " ms left");
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// A call that runs out of time lets go of what it holds: the realm stops between jobs, and
// what is left gets some grace, without host calls (§12.3). So neither permits its calls share
// nor a loop that works for them is lost with it. realm-guest.test.mjs (testOutOfTimeLetsGo,
// testLoopOutlivesItsWakers) runs more of this on the JS targets.
func TestGuestRealmOutOfTimeLetsGo(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("gate-seam.js", `
		globalThis.__nevers = 0;
		globalThis.__guestSeam = (name, tag) => {
		  if (name !== "never") return Promise.resolve(tag);
		  __nevers++;
		  return new Promise(() => {});
		};
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	// Eight permits, and a loop. 1 holds every permit for calls that never answer, with 40 more
	// in line; 2 wakes the loop and spins; 3 wants a permit and an item from the loop; 9 tells
	// how many permits are out and wanted.
	newTestRealmBudget(t, "{}", `
		let out = 0, wake;
		const waiting = [], items = [];
		const admit = () => { while (waiting.length > 0 && out < 8) { out++; waiting.shift()(); } };
		async function permit(name, tag) {
		  if (out < 8) out++; else await new Promise((go) => waiting.push(go));
		  try { return await host.call(name, tag); } finally { out--; admit(); }
		}
		(async () => {
		  for (;;) {
		    await new Promise((r) => { wake = r; });
		    while (items.length > 0) { const it = items.shift(); it.resolve(await host.call("echo", it.tag)); }
		  }
		})();
		const submit = (tag) => new Promise((resolve) => { items.push({ tag, resolve }); wake(); });
		async function onHost(tag) {
		  if (tag[0] === 9) return Uint8Array.of(out, waiting.length);
		  globalThis.__deferred = true;
		  if (tag[0] === 1) await Promise.all(Array.from({ length: 48 }, () => permit("never", tag)));
		  if (tag[0] === 2) { submit(tag); for (;;) {} }
		  await permit("echo", tag);
		  return await submit(tag);
		}
	`, 2000)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		const outcome = (n, ms) => __realm.call(Uint8Array.of(n), ms).then((b) => [...b].join(), (e) => e.message);
		for (const n of [1, 2]) {
		  const lost = await outcome(n, 300);
		  if (!/deadline/.test(lost)) throw new Error("call " + n + " did not run out of time: " + lost);
		  const next = await outcome(3);
		  if (next !== "3") throw new Error("the call after " + n + " was not served: " + next);
		}
		if (__nevers !== 8) throw new Error("work in line went on past its deadline: " + __nevers + " host calls");
		const left = await outcome(9);
		if (left !== "0,0") throw new Error("permits out and wanted after all: " + left);
		return new Uint8Array();
	})`, 20*time.Second); err != nil {
		t.Fatal(err)
	}
}

// Jobs that each queue two more never run dry, and end with their call all the same, however
// coarse the platform's clock (Windows moves its own half a millisecond or more at a time).
func TestGuestRealmEndlessJobsEndAtTheDeadline(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `__buildGuestSeam([], null);`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealmBudget(t, "{}", `
		function again() { const p = Promise.resolve(); p.then(again); p.then(again); }
		function onHost() { again(); return new Promise(() => {}); }
	`, 200)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	start := time.Now()
	if _, err := realmCall("again", nil); err == nil {
		t.Fatal("jobs that never run dry were not stopped")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stopped after %s, want near the 200ms budget", d)
	}
}

// An ownTurns realm resumes a host call that outlived its answered invocation as a new turn
// (§12.3): under the realm's own ceiling, not that invocation's spent clock.
// realm-guest.test.mjs (testOwnTurnsResumeAsNewTurns) runs the same scenario on the JS
// targets.
func TestGuestRealmOwnTurnsResumeAsNewTurns(t *testing.T) {
	guestSeamRealm(t)
	// `park` never answers, so its own handoff deadline settles it once the invocation's
	// 300 ms are spent; `remaining` records the remainder the realm handed the continuation.
	if _, err := qc.Eval("parking-seam.js", `
		globalThis.__remaining = [];
		globalThis.__guestSeam = (name, tag, budget) => {
		  if (name === "remaining") {
		    __remaining.push(budget.remainingMs);
		    return Promise.resolve(tag);
		  }
		  return new Promise(() => {});
		};
		globalThis.__src = "function onHost(tag) {" +
		  "  host.call('park', tag).then(() => {}, () => {})" +
		  "    .then(() => host.call('remaining', tag)).catch(() => {});" +
		  "  return tag;" +
		  "}";
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	if _, err := callRealm(`(async () => {
		globalThis.__realm = __hostRealm(await createRealm({ source: __src, hostCall: __guestSeam,
		  deadlineMs: 300, ownTurns: true }));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal("createRealm:", err)
	}
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		await __realm.call(Uint8Array.of(1));
		for (let waited = 0; __remaining.length === 0 && waited < 2000; waited += 10)
		  await new Promise((r) => setTimeout(r, 10));
		if (!(__remaining.length === 1 && __remaining[0] > 200))
		  throw new Error("the answer resumed under the spent invocation: " + JSON.stringify(__remaining));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// Each host-call continuation after an ownTurns invocation answers resumes as a new turn
// (§12.3): a chain of awaits that outlives one turn's deadline still completes.
// realm-guest.test.mjs (testOwnTurnsAnswerChainKeepsFreshTurns) runs the same scenario on
// the JS targets.
func TestGuestRealmOwnTurnsAnswerChainKeepsFreshTurns(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("chaining-seam.js", `
		globalThis.__seen = [];
		globalThis.__guestSeam = (name, tag) => new Promise((resolve) => setTimeout(() => {
		  __seen.push(name);
		  resolve(tag);
		}, 30));
		globalThis.__src = "async function chain(tag) {" +
		  "  for (let i = 0; i < 6; i++) await host.call('step', tag);" +
		  "  await host.call('done', tag);" +
		  "}" +
		  "function onHost(tag) { chain(tag).catch(() => {}); return tag; }";
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	if _, err := callRealm(`(async () => {
		globalThis.__realm = __hostRealm(await createRealm({ source: __src, hostCall: __guestSeam,
		  deadlineMs: 100, ownTurns: true }));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal("createRealm:", err)
	}
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		await __realm.call(Uint8Array.of(1));
		for (let waited = 0; !__seen.includes("done") && waited < 1500; waited += 10)
		  await new Promise((r) => setTimeout(r, 10));
		const steps = __seen.filter((n) => n === "step").length;
		if (steps !== 6 || !__seen.includes("done"))
		  throw new Error("every continuation must get a fresh turn: " + JSON.stringify(__seen));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// An ownTurns invocation that has not answered stays bound by its own deadline (§12.3):
// only work carried on after the guest answered resumes as a new turn.
// realm-guest.test.mjs (testOwnTurnsUnansweredKeepsItsDeadline) runs the same scenario on
// the JS targets.
func TestGuestRealmOwnTurnsUnansweredKeepsItsDeadline(t *testing.T) {
	guestSeamRealm(t)
	// Eight 30 ms calls in a row overrun the invocation's 100 ms; `done` comes after them.
	if _, err := qc.Eval("stepping-seam.js", `
		globalThis.__seen = [];
		globalThis.__guestSeam = (name, tag) => {
		  __seen.push(name);
		  return new Promise((resolve) => setTimeout(() => resolve(tag), 30));
		};
		globalThis.__src = "async function onHost(tag) {" +
		  "  for (let i = 0; i < 8; i++) await host.call('step', tag);" +
		  "  await host.call('done', tag);" +
		  "  return tag;" +
		  "}";
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	if _, err := callRealm(`(async () => {
		globalThis.__realm = __hostRealm(await createRealm({ source: __src, hostCall: __guestSeam,
		  deadlineMs: 100, ownTurns: true }));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal("createRealm:", err)
	}
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		const caller = await __realm.call(Uint8Array.of(1)).then(() => "answered", (e) => e.message);
		if (!/deadline/.test(caller)) throw new Error("the caller's wait did not end at the deadline: " + caller);
		await new Promise((r) => setTimeout(r, 500));
		if (__seen.includes("done")) throw new Error("the guest ran on past its deadline: " + __seen.join(","));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// An ownTurns realm runs every invocation on its own ceiling: a caller's deadline bounds
// that caller's wait and nothing else (§12.3). realm-guest.test.mjs (testOwnTurns) runs
// the same scenario on the JS targets.
func TestGuestRealmOwnTurns(t *testing.T) {
	guestSeamRealm(t)
	// `wait` answers when the harness says; `remaining` records the remainder the realm
	// handed the turn by then.
	if _, err := qc.Eval("own-turns-seam.js", `
		globalThis.__remaining = [];
		globalThis.__guestSeam = (name, tag, budget) => {
		  if (name === "remaining") {
		    __remaining.push(budget.remainingMs);
		    return Promise.resolve(tag);
		  }
		  return new Promise((resolve) => { globalThis.__release = resolve; });
		};
		globalThis.__src = "async function onHost(tag) {" +
		  "  try { await host.call('wait', tag); await host.call('remaining', tag); } catch {}" +
		  "  return tag;" +
		  "}";
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	if _, err := callRealm(`(async () => {
		globalThis.__realm = __hostRealm(await createRealm({ source: __src, hostCall: __guestSeam,
		  deadlineMs: 5000, ownTurns: true }));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal("createRealm:", err)
	}
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	if _, err := callRealm(`(async () => {
		const caller = await __realm.call(Uint8Array.of(1), 50).then(() => "answered", (e) => e.message);
		if (!/deadline/.test(caller)) throw new Error("the caller's own deadline did not bound its wait: " + caller);
		await new Promise((r) => setTimeout(r, 100));
		__release(new Uint8Array());
		for (let waited = 0; __remaining.length === 0 && waited < 2000; waited += 10)
		  await new Promise((r) => setTimeout(r, 10));
		if (!(__remaining.length === 1 && __remaining[0] > 1000))
		  throw new Error("the turn ran on the caller's 50 ms: " + JSON.stringify(__remaining));
		return new Uint8Array();
	})`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// Closing a realm settles the calls it still owes instead of leaving them hanging.
//
// The same failure as a budget interrupt, with the same fix: an initiator's promise lives
// inside the realm, so a close with calls outstanding leaves the caller waiting on
// something that can no longer resolve, so dispose() fails its pending callers.
func TestGuestRealmCloseSettlesInflightCall(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("setup.js", `
		globalThis.__peer = toHex(sodium.crypto_sign_keypair().publicKey);
		__buildGuestSeam(["_net"],
			() => new Promise(() => {}));
	`); err != nil {
		t.Fatal("setup:", err)
	}
	// The transport never settles, so the guest waits forever and the realm is closed
	// under a live call.
	newTestRealmBudget(t, fmt.Sprintf(`{"peer":%q}`, mustEvalString(t, qc, `__peer`)), `
		function fromHex(h) {
		  const out = new Uint8Array(h.length / 2);
		  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
		  return out;
		}
		async function onHost() {
		  const peer = fromHex(APP.peer);
		  const proto = [0x74, 0x65, 0x73, 0x74];
		  const req = new Uint8Array(32 + 1 + proto.length);
		  req.set(peer, 0);
		  req[32] = proto.length;
		  req.set(proto, 33);
		  await host.call("_net", req);
		  return new Uint8Array([1]);
		}
	`, 0)

	if _, err := qc.Eval("close.js", `
		__realm.call(new Uint8Array(0)).then(
			() => { globalThis.__outcome = "resolved"; },
			(e) => { globalThis.__outcome = "rejected: " + (e && e.message || e); });
		__realm.dispose();
	`); err != nil {
		t.Fatal("close:", err)
	}
	// One bounded await is enough to drive the loop; the rejection must arrive in it.
	_, _ = callRealm("(() => new Promise(r => setTimeout(() => r(new Uint8Array(0)), 50)))", 5*time.Second)
	got := mustEvalString(t, qc, `String(globalThis.__outcome)`)
	if got == "undefined" {
		t.Fatal("call was stranded: closing the realm left its caller unsettled")
	}
	t.Logf("caller settled with: %s", got)
}

// A host call whose handler has its answer comes back in the frame that asked, with nothing
// parked: more unawaited calls than the outstanding-call cap all answer. An answer that
// does not fit the byte allowance still rejects at the await, as it does when it arrives
// late. The JS target's twin is in WASM/tests/verify-hardening.mjs.
func TestGuestRealmAnswersAtOnceWhenTheHostAlreadyHasIt(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("at-once-seam.js", `
		globalThis.__guestSeam = (name, payload) => name === "hold" ? new Promise(() => {})
		  : name === "wide" ? new Uint8Array(64) : Uint8Array.of(payload[0] ^ 1);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", `
		async function onHost(arg) {
		  if (arg[1] === 109) { // "many"
		    const calls = [];
		    for (let i = 0; i < 300; i++) calls.push(host.call("now", new Uint8Array([i & 255])));
		    const answers = await Promise.all(calls);
		    return new Uint8Array([answers.length & 255, answers[299][0]]);
		  }
		  host.call("hold", new Uint8Array(16 * 1024 * 1024 - 8));
		  let thrown = 0, rejected = 0;
		  try { await host.call("wide", new Uint8Array(4)).catch(() => { rejected = 1; }); } catch { thrown = 1; }
		  return new Uint8Array([thrown, rejected]);
		}
	`)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()
	if got, err := realmCall("many", nil); err != nil || !bytes.Equal(got, []byte{300 & 255, 299&255 ^ 1}) {
		t.Fatalf("300 unawaited calls answered %v, err = %v; want all of them, none held against the cap", got, err)
	}
	if got, err := realmCall("wide", nil); err != nil || !bytes.Equal(got, []byte{0, 1}) {
		t.Fatalf("an answer past the byte allowance gave [thrown rejected] = %v, err = %v; want [0 1]", got, err)
	}
}

// A large crypto payload is worked on in the realm's own memory (host/util.ts `Lent`), on a
// path small ones never take: it answers as the platform's primitives do, a wrong tag and a
// call that is not framed right included.
func TestGuestCryptoInPlace(t *testing.T) {
	guestSeamRealm(t)
	if _, err := qc.Eval("build.js", `
		__buildGuestSeam([], null);
		globalThis.__inPlace = 0;
		globalThis.__guestSeam = ((seam) => Object.assign((name, payload, budget, into) => {
		  if (into) __inPlace++;
		  return seam(name, payload, budget, into);
		}, seam))(__guestSeam);
	`); err != nil {
		t.Fatal("build seam:", err)
	}
	newTestRealm(t, "{}", `
		function onHost(b) {
		  const name = String.fromCharCode(...b.subarray(1, 1 + b[0]));
		  return host.call("crypto/" + name, b.subarray(1 + b[0]));
		}
	`)
	defer func() { _, _ = qc.Eval("dispose.js", `__realm.dispose()`) }()

	pattern := func(n int, by byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i>>8) ^ byte(i)*by
		}
		return b
	}
	nonce, key, ad, msg := pattern(12, 3), pattern(32, 5), pattern(37, 7), pattern(1<<20, 11)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	// [npub 12][key 32][adLen u32][ad][body]
	frame := func(adLen int, ad, body []byte) []byte {
		f := binary.BigEndian.AppendUint32(append(append([]byte(nil), nonce...), key...), uint32(adLen))
		return append(append(f, ad...), body...)
	}
	flipped := func(b []byte, at int) []byte {
		b = append([]byte(nil), b...)
		b[at] ^= 1
		return b
	}
	sum, sealed := sha256.Sum256(msg), gcm.Seal(nil, nonce, msg, ad)
	opened, refused := append([]byte{1}, msg...), []byte{0}
	const seal, open = "aes256gcm/seal", "aes256gcm/open"
	longAd := pattern(20<<10, 13)
	cases := []struct {
		what, name string
		arg, want  []byte
	}{
		{"a hash", "sha256", msg, sum[:]},
		{"a seal", seal, frame(len(ad), ad, msg), sealed},
		{"an open", open, frame(len(ad), ad, sealed), opened},
		{"a wrong tag", open, frame(len(ad), ad, flipped(sealed, len(sealed)-1)), refused},
		{"a changed byte", open, frame(len(ad), ad, flipped(sealed, 0)), refused},
		{"other associated data", open, frame(len(ad), flipped(ad, 0), sealed), refused},
		{"less than a tag", open, frame(len(longAd), longAd, sealed[:15]), refused},
		{"an open after those", open, frame(len(ad), ad, sealed), opened},
		{"associated data alone", seal, frame(len(longAd), longAd, nil), gcm.Seal(nil, nonce, nil, longAd)},
	}
	for _, c := range cases {
		if got, err := realmCall(c.name, c.arg); err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s: %d bytes, %v, want %d as the platform answers", c.what, len(got), err, len(c.want))
		}
	}
	if got := evalString(t, "String(__inPlace)"); got != strconv.Itoa(len(cases)) {
		t.Fatalf("%s of %d calls ran in place", got, len(cases))
	}
	// Associated data that runs past the call is refused, and the realm goes on.
	if out, err := realmCall(open, frame(len(msg)+1, nil, msg)); err == nil {
		t.Fatalf("a mis-framed call answered %d bytes", len(out))
	}
	// Either side of the size a payload is lent from (engine-realm.ts HAND_OVER_BYTES).
	for _, n := range []int{16<<10 - 1, 16 << 10} {
		body := msg[:n-48-len(ad)]
		if got, err := realmCall(seal, frame(len(ad), ad, body)); err != nil || !bytes.Equal(got, gcm.Seal(nil, nonce, body, ad)) {
			t.Errorf("a %d-byte call: %d bytes, %v", n, len(got), err)
		}
	}
	if got := evalString(t, "String(__inPlace)"); got != strconv.Itoa(len(cases)+2) {
		t.Fatalf("in place count %s after a mis-framed call and one either side of the limit, want %d", got, len(cases)+2)
	}
}
