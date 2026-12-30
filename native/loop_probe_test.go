package main

import (
	"container/heap"
	"strings"
	"testing"
	"time"

	"seedkernel/qjs"
)

// TestQjsPumpModel checks the two facts the Go-owned event loop relies on:
//
//  1. Invoke (QJS_Call) does not run the job queue: a microtask queued during an invoked
//     JS callback stays pending afterwards.
//  2. Pump does run it, draining that pending microtask, and returns promptly: the engine
//     has no timers or I/O of its own, so the drain has nothing to wait on.
func TestQjsPumpModel(t *testing.T) {
	rt, err := qjs.New(testEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	c := rt.Context()

	if _, err := c.Eval("setup.js", `
		globalThis.__flag = 0;
		globalThis.kick = () => { queueMicrotask(() => { globalThis.__flag = 1; }); };
	`); err != nil {
		t.Fatal("setup:", err)
	}

	// Call kick() via Invoke: this queues a microtask but must not run it.
	kick := c.Global().GetPropertyStr("kick")
	if _, err := c.Invoke(kick, c.Global()); err != nil {
		t.Fatal("invoke kick:", err)
	}
	flagAfterInvoke := c.Global().GetPropertyStr("__flag").Int32()

	if err := c.Pump(); err != nil {
		t.Fatal("pump:", err)
	}
	flagAfterPump := c.Global().GetPropertyStr("__flag").Int32()

	if flagAfterInvoke != 0 {
		t.Fatalf("Invoke ran the queued microtask (flag=%d); the loop cannot decide when guest jobs run", flagAfterInvoke)
	}
	if flagAfterPump != 1 {
		t.Fatalf("Pump did not drain the queued microtask (flag=%d); the Go-driven loop is not viable", flagAfterPump)
	}
}

// Node ends the process on an unhandled rejection, and the shell is the same TS on both
// targets, so the native loop fails the same way: the await driving it returns the
// rejection, and main exits with it. A rejection handled before the queue drains does not
// count, and the failure is reported once, not inherited by the next await.
func TestUnhandledRejectionFailsTheAwait(t *testing.T) {
	bootRealm(t)
	if _, err := callRealm(`(async () => {
		const p = Promise.reject(new Error("handled later"));
		await null;
		p.catch(() => {});
		return new Uint8Array(0);
	})`, 5*time.Second); err != nil {
		t.Fatalf("a rejection handled before the queue drained was reported: %v", err)
	}

	_, err := callRealm(`(async () => {
		Promise.reject(new Error("nobody listens"));
		return new Uint8Array(0);
	})`, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "unhandled promise rejection") ||
		!strings.Contains(err.Error(), "nobody listens") {
		t.Fatalf("got %v, want the unhandled rejection", err)
	}

	if _, err := callRealm(`(async () => new Uint8Array(0))`, 5*time.Second); err != nil {
		t.Fatalf("the next await inherited the failure: %v", err)
	}
}

// The host realm's monotonic clock must return fractional milliseconds, as Node and the
// browsers do. The guest seam measures host compute across one synchronous handler
// (host/guest-seam.ts), and an ed25519 verify takes less than a millisecond: a truncating
// clock would count every one as free, and with it a wake re-arm loop built from them
// (§12.3). Nothing else fails if this regresses, so it is checked here.
func TestHostClockIsSubMillisecond(t *testing.T) {
	bootRealm(t)
	// Two readings around a busy wait far shorter than a millisecond. Whole-ms truncation
	// gives "0" for the difference except when a reading straddles a tick, so the loop
	// retries: one fractional reading is enough, many zeroes are not.
	got := evalString(t, `(() => {
	  for (let attempt = 0; attempt < 100; attempt++) {
	    const started = performance.now();
	    while (performance.now() === started) { /* wait for the clock to move at all */ }
	    const step = performance.now() - started;
	    if (step > 0 && step < 1) return "fractional";
	  }
	  return "whole milliseconds";
	})()`)
	if got != "fractional" {
		t.Fatalf("performance.now() moves in %s; host-service compute would meter as zero", got)
	}
}

// TestAwaitIgnoresStaleSettle covers the one way a finished await can affect the next one.
// __settle is installed once and outlives the await that wrote it, and the loop's timer
// heap is shared across awaits, so the promise of a timed-out call can resolve during a
// later await; it must not settle that await with the previous call's result. The first
// await here abandons a 300ms promise after 60ms; the second runs long enough (500ms) for
// that promise to resolve inside it.
func TestAwaitIgnoresStaleSettle(t *testing.T) {
	ensureBooted(t)

	_, err := awaitWithin(`(new Promise(r => setTimeout(() => r(new Uint8Array([7])), 300)))`, 60*time.Millisecond)
	if err == nil || err.Error() != "await: timed out" {
		t.Fatalf("first await: err=%v, want a time-out", err)
	}

	value, err := awaitWithin(`(new Promise(r => setTimeout(() => r(new Uint8Array([1])), 500)))`, 5*time.Second)
	if err != nil {
		t.Fatalf("second await: %v", err)
	}
	if len(value) != 1 || value[0] != 1 {
		t.Fatalf("second await settled with %v — the abandoned await's result leaked into it", value)
	}
}

// TestLoopTimerRunsDuringTaskBacklog checks timer fairness against a queue that never
// empties: a streaming peer posts each delivery as the loop drains the last, so step() must
// take only the tasks queued when its drain began, or the timers wait until the producers
// pause.
func TestLoopTimerRunsDuringTaskBacklog(t *testing.T) {
	rt, err := qjs.New(testEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	l := newEventLoop(rt.Context())
	count, fired := 0, false
	cb := l.c.Function(func(c *qjs.Context, _ []qjs.Value) (qjs.Value, error) {
		fired, l.stopped = true, true
		return qjs.Value{}, nil
	})
	var task func()
	task = func() {
		count++
		if count == 1 {
			// Make a timer due during the task phase, while more tasks keep arriving.
			l.nextID++
			timer := &jsTimer{id: l.nextID, deadline: time.Now(), cb: cb}
			heap.Push(&l.timers, timer)
			l.byID[timer.id] = timer
		}
		if count < 1000 {
			l.post(task)
		} else {
			l.stopped = true
		}
	}
	l.post(task)
	l.run()
	if !fired || count >= 1000 {
		t.Fatalf("timer starved behind %d tasks", count)
	}
}

// TestLoopTaskRunsDuringZeroDelayTimers is the reverse: a callback that re-arms itself at
// zero delay (as a guest can re-arm a 0 ms wake from inside its own wake) must not keep the
// timer phase running, just as Node never runs a timer armed during that phase.
func TestLoopTaskRunsDuringZeroDelayTimers(t *testing.T) {
	rt, err := qjs.New(testEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	l := newEventLoop(rt.Context())
	if _, err := l.c.Eval("chain.js", `
		globalThis.fires = 0;
		const again = () => { if (++globalThis.fires < 1000) setTimeout(again, 0); };
		setTimeout(again, 0);
	`); err != nil {
		t.Fatal(err)
	}
	fires := int32(-1)
	l.post(func() {
		fires = l.c.Global().GetPropertyStr("fires").Int32()
		l.stopped = true
	})
	l.run()
	for _, tm := range l.timers {
		tm.cb.Free() // the chain's next link, still armed when the task stopped the loop
	}
	if fires >= 1000 {
		t.Fatalf("task starved behind %d zero-delay timer fires", fires)
	}
}

// TestPostAfterShutdownReturns: once a boot is torn down (done closed), a goroutine posting
// into its loop's full queue gives up rather than block on a loop that never runs again.
func TestPostAfterShutdownReturns(t *testing.T) {
	l := &eventLoop{tasks: make(chan func(), 1), done: make(chan struct{})}
	l.post(func() {}) // the queue is full
	close(l.done)
	posted := make(chan struct{})
	go func() {
		l.post(func() {})
		close(posted)
	}()
	select {
	case <-posted:
	case <-time.After(5 * time.Second):
		t.Fatal("post blocked on a torn-down loop")
	}
}

// TestTimersOfOneDeadlineFireAsArmed: Windows' clock stands still between timers armed
// together, and those fire in the order they were armed, as everywhere.
func TestTimersOfOneDeadlineFireAsArmed(t *testing.T) {
	var h timerHeap
	now := time.Now()
	for id := int64(1); id <= 50; id++ {
		heap.Push(&h, &jsTimer{id: id, deadline: now})
	}
	for id := int64(1); id <= 50; id++ {
		if got := heap.Pop(&h).(*jsTimer).id; got != id {
			t.Fatalf("timer %d fired in place of timer %d", got, id)
		}
	}
}
