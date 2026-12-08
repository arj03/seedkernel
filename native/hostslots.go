// Host updates (§12.9): which host blob each boot runs, and the trial that commits a staged
// one. The rules are the shared loader script (WASM/host/slots.ts, embedded as loader.js),
// which this file runs in a QuickJS realm of the loader's own: never the host's, so a
// broken host cannot break its own rollback, and only ever the script built into this
// binary. Go keeps the clock the health window runs on.
package main

import (
	_ "embed"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"seedkernel/qjs"
)

// loaderScript is the shared loader script (scripts/bundle-host.mjs build/loader.js).
//
//go:embed loader.js
var loaderScript string

// loader is the loader script's realm. Calls come from main, from the host's loop (a
// staging) and from the health timer, so they take turns.
type loader struct {
	mu sync.Mutex
	rt *qjs.Runtime
	qc *qjs.Context
	// abi is the platform ABI this binary implements: the loader script's PLATFORM_ABI
	// (host/abi.ts), built with it, so the number is written down once.
	abi int
}

// newLoader stands the realm up on engine, the genesis blob's, with the script's `Loader`
// over the command line.
func newLoader(engine []byte, argv []string, genesis []byte) (*loader, error) {
	rt, err := qjs.New(engine)
	if err != nil {
		return nil, fmt.Errorf("loader: %w", err)
	}
	l := &loader{rt: rt, qc: rt.Context()}
	exposeFs(l.qc)
	b := l.qc.NewObject()
	b.SetPropertyStr("log", l.qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		fmt.Fprintln(os.Stderr, "  host   "+args[0].String())
		return qjs.Value{}, nil
	}))
	// The clock: fn runs after ms, in turn with the other callers. It runs as a task on the
	// running host's loop, as Node's timer runs on the host's thread, so a host wedged in a
	// turn never reaches the end of its window (§12.9).
	b.SetPropertyStr("after", l.qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		fn, loop := args[1].Dup(), el
		time.AfterFunc(time.Duration(args[0].Int64())*time.Millisecond, func() {
			loop.post(func() {
				l.mu.Lock()
				defer l.mu.Unlock()
				dispatch(l.qc, "loader", fn)
				fn.Free()
			})
		})
		return qjs.Value{}, nil
	}))
	l.qc.Global().SetPropertyStr("bridge", b)
	// argv crosses as one string, each argument behind a NUL, which no argument holds.
	var args strings.Builder
	for _, a := range argv {
		args.WriteString("\x00" + a)
	}
	err = l.call(loaderScript, nil)
	if err == nil {
		err = l.call(`globalThis.__loader = new Loader(__fs, __a0.split('\0').slice(1), new Uint8Array(__a1),
			__a2 || undefined, bridge.log, bridge.after)`, nil, args.String(), genesis,
			os.Getenv("SEEDKERNEL_HOST_HEALTH_MS"))
	}
	if err == nil {
		err = l.call(`PLATFORM_ABI`, func(v qjs.Value) { l.abi = int(v.Int32()) })
	}
	if err != nil {
		rt.Close()
		return nil, err
	}
	return l, nil
}

// call evaluates expr in turn with the other callers, with args (strings, bytes, bools)
// as __a0…__aN, and hands its value to read, borrowed for the call; nil ignores it.
func (l *loader) call(expr string, read func(qjs.Value), args ...any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	g := l.qc.Global()
	for i, a := range args {
		var v qjs.Value
		switch a := a.(type) {
		case string:
			v = l.qc.NewString(a)
		case []byte:
			v = l.qc.NewArrayBuffer(a)
		case bool:
			v = l.qc.NewBool(a)
		}
		g.SetPropertyStr("__a"+strconv.Itoa(i), v) // takes the reference
	}
	defer func() {
		for i := range args {
			g.SetPropertyStr("__a"+strconv.Itoa(i), l.qc.NewUndefined())
		}
	}()
	v, err := l.qc.Eval("loader.js", expr)
	if err != nil {
		return err
	}
	defer v.Free()
	if read != nil {
		read(v)
	}
	return nil
}

// readBool reads a JS boolean into out.
func readBool(out *bool) func(qjs.Value) {
	return func(v qjs.Value) { *out = v.Int32() != 0 }
}
