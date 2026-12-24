// seedkernel native loader (§12.9). It runs the host script in a host blob (hostblob.go)
// on QuickJS, over the platform ABI (WASM/host/abi.ts): files, sockets, entropy, AES-GCM
// and SHA-256, and the engine table realms, private modules and the host's crypto run on
// (engine.go). Everything a node does is in the blob, the checks on its successor
// included; the loader only chooses which blob boots (main). Pure Go, one static binary.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"

	"seedkernel/qjs"
)

// genesisGz is the host blob this binary was built with (scripts/build-host-blob.mjs),
// gzipped by build:native-host: most of it is wasm, which gzip takes to 40%.
//
//go:embed host.skb.gz
var genesisGz []byte

// genesisHost is genesisGz inflated, the blob this binary runs unless told otherwise.
var genesisHost = func() []byte {
	r, err := gzip.NewReader(bytes.NewReader(genesisGz))
	if err != nil {
		panic(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	return b
}()

var (
	ctx = context.Background()
	qc  *qjs.Context
	qrt *qjs.Runtime
	el  *eventLoop
	nh  *netHost
	uh  *udpHost

	// bootBlob is the host blob boot runs, and the one running since: genesisHost, or the
	// rule's choice (main).
	bootBlob = genesisHost
	// hostDir holds the host blobs this loader keeps, beside the host's --dir.
	hostDir string
)

// abi is the platform ABI this binary implements (host/abi.ts PLATFORM_ABI). The host
// script refuses a loader of another at load, so a mismatch fails every boot.
const abi = 6

// genesisVersion is genesisHost's version.
var genesisVersion = hostVersion(genesisHost)

// ───────────────────────── the realm and its primitives ─────────────────────────

// boot reads bootBlob, then stands up the engines, the host realm and its primitives, and
// runs the host script. Each boot releases the previous one's engines.
func boot() error {
	shutdown()
	script, engine, err := hostParts(bootBlob)
	if err != nil {
		return err
	}

	// An unhandled rejection ends the process, as on Node.
	if qrt, err = qjs.New(engine, qjs.TrackRejections()); err != nil {
		return fmt.Errorf("qjs.New: %w", err)
	}
	qc = qrt.Context()
	el = newEventLoop(qc)
	// The bundle's module scope reaches for these primitives, so it evaluates last.
	exposeFs(qc)
	nh = exposeNet(qc, el)
	uh = exposeUdp(qc, el)
	exposeBridge(qc)
	done, err := qc.Eval("host.js", script)
	if err != nil {
		return fmt.Errorf("host script: %w", err)
	}
	done.Free()
	return nil
}

// shutdown releases a previous boot: the network, every realm, and the wazero runtimes.
// A boot whose realm stood up stood up the rest with it.
func shutdown() {
	if qrt == nil {
		return
	}
	// The network first, so its readers stop posting into the realm freed below.
	nh.close()
	uh.close()
	for _, e := range engines {
		e.close()
	}
	engines = map[int64]*engineInstance{}
	close(el.done)
	qrt.Close()
	qrt, qc, el, nh, uh = nil, nil, nil, nil, nil
}

// exposeBridge installs `bridge`, typed in host/abi.ts.
func exposeBridge(qc *qjs.Context) {
	b := qc.NewObject()

	// The platform ABI this loader implements, which the host script checks first.
	b.SetPropertyStr("abi", qc.NewInt32(int32(abi)))
	b.SetPropertyStr("banner", qc.NewString("seedkernel-native"))
	// The operator's world (host/cli.ts): arguments and stdio; its files are `__fs`.
	b.SetPropertyStr("argv", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// Each behind a NUL, which no argument holds.
		return qc.NewString(strings.Join(os.Args[1:], "\x00")), nil
	}))
	// The running host blob, which carries the realm engine and the host's crypto.
	b.SetPropertyStr("hostBlob", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return qc.NewArrayBuffer(bootBlob), nil
	}))
	// Keep a host blob, which the running host checked, as new.skb for the next serving
	// start (main).
	b.SetPropertyStr("stageHost", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		env, err := args[0].View()
		if err == nil {
			err = writeFileAtomic(filepath.Join(hostDir, "new.skb"), env, true)
		}
		return qjs.Value{}, err
	}))
	installSymmetric(qc, b)
	// The engine's own UTF-8, for the script's TextEncoder and TextDecoder
	// (host/native-polyfills.ts).
	b.SetPropertyStr("utf8Encode", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return qc.NewArrayBuffer([]byte(args[0].String())), nil
	}))
	b.SetPropertyStr("utf8Decode", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		bytes, err := args[0].View()
		if err != nil {
			return qjs.Value{}, err
		}
		return qc.NewString(string(bytes)), nil
	}))
	b.SetPropertyStr("random", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		out := make([]byte, args[0].Int32())
		crand.Read(out)
		return qc.NewArrayBuffer(out), nil
	}))
	b.SetPropertyStr("log", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// The realm's console; stderr, since stdout is `--op`'s data channel.
		fmt.Fprintln(os.Stderr, args[0].String())
		return qjs.Value{}, nil
	}))
	b.SetPropertyStr("stdout", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		bytes, err := args[0].View()
		if err != nil {
			return qjs.Value{}, err
		}
		_, err = os.Stdout.Write(bytes)
		return qjs.Value{}, err
	}))
	b.SetPropertyStr("stdin", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// `--op`'s argument, read whole and only on demand. A terminal is nothing piped in.
		if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return qc.NewArrayBuffer([]byte{}), nil
		}
		bytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			return qjs.Value{}, err
		}
		return qc.NewArrayBuffer(bytes), nil
	}))

	installEngineBridge(qc, b) // engine.go
	qc.Global().SetPropertyStr("bridge", b)
}

// ───────────────────────── entry ─────────────────────────

// main boots the host the rule chooses and runs its operator flow (host/cli.ts), and while
// it serves, its loop. The rule (§12.9): a start that serves (--listen or --relay) tries
// new.skb, deleted first so a start that dies trying it reverts too. Once its flow succeeds
// it is kept as good.skb; if it fails, the good host boots instead: good.skb when above
// genesis, and genesis when not or when good.skb fails to boot. Genesis is the only floor:
// §12.9 says why.
func main() {
	// One P by default: all engine work is on the loop goroutine, and extra Ps only add
	// wakeups per message. GOMAXPROCS overrides.
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(1)
	}
	args := os.Args[1:]
	// The default is host/abi.ts DEFAULT_DIR.
	hostDir = strings.TrimRight(argValue(args, "dir", "./data"), `/\`) + ".host"
	// Owner-only from the first run, as the key is; one that exists is used as found.
	os.MkdirAll(hostDir, 0o700)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() { <-sig; os.Exit(0) }()

	var serving bool
	var err error
	trialOK := false
	if argValue(args, "listen", "") != "" || argValue(args, "relay", "") != "" {
		env := keptHost("new.skb")
		if os.Remove(filepath.Join(hostDir, "new.skb")) == nil && env != nil {
			bootBlob = env
			if err = boot(); err == nil {
				serving, err = runMain()
			}
			trialOK = err == nil
			if !trialOK {
				hostLog("reverted new.skb: " + err.Error())
			} else if writeFileAtomic(filepath.Join(hostDir, "good.skb"), env, true) == nil {
				hostLog(fmt.Sprintf("kept v%d as good.skb", hostVersion(env)))
			}
		}
	}
	if !trialOK {
		// Only a boot that fails passes good over: its operator flow failing is the
		// operator's, and would only fail again.
		if bootBlob = keptHost("good.skb"); bootBlob != nil {
			if err = boot(); err != nil {
				hostLog("good.skb failed, so genesis boots: " + err.Error())
			}
		}
		if bootBlob == nil || err != nil {
			bootBlob = genesisHost
			err = boot()
		}
		if err == nil {
			serving, err = runMain()
		}
	}
	if err == nil && serving {
		el.stopped = false
		el.run()
		err = el.err
	}
	if err != nil {
		fatal("seedkernel", err)
	}
}

// runMain runs the booted host's operator flow, which answers whether the node serves. No
// watchdog: the steps that can hang carry their own deadlines.
func runMain() (serving bool, err error) {
	err = el.await("runMain()", func(v qjs.Value) { serving = v.Int32() != 0 })
	return serving, err
}

// keptHost is the host blob kept as name in hostDir when it is newer than genesis, and
// otherwise nil. One for another platform ABI fails at boot.
func keptHost(name string) []byte {
	env, err := os.ReadFile(filepath.Join(hostDir, name))
	if err != nil {
		return nil
	}
	if v := hostVersion(env); v <= genesisVersion {
		hostLog(fmt.Sprintf("ignored %s: v%d is not above the built-in v%d", name, v, genesisVersion))
		return nil
	}
	return env
}

// argValue is --name's value as host/cli.ts reads it (`--name value` or `--name=value`, the
// last one winning), or v when it is not given.
func argValue(args []string, name, v string) string {
	for i, a := range args {
		if a == "--"+name && i+1 < len(args) {
			v = args[i+1]
		} else if s, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			v = s
		}
	}
	return v
}

// hostLog is one line about the choice of host.
func hostLog(line string) {
	fmt.Fprintln(os.Stderr, "  host   "+line)
}

// fatal reports a failure and exits non-zero.
func fatal(stage string, err error) {
	fmt.Fprintln(os.Stderr, "ERROR: "+stage+": "+err.Error())
	os.Exit(1)
}
