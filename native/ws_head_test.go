package main

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// ── what a stranger's upgrade head costs this realm ──────────────────────────
//
// An accepting WebSocket link buffers bytes until it sees `\r\n\r\n`, and
// `WsFramer.scanHead` looks for it as each slice arrives. The sender picks the slice size,
// so the same 16 KiB of head is one scan or sixteen thousand, and the difference is work
// this node does for an unauthenticated peer, on the realm every other link shares.

// wsHeadJS evaluates the signed transport bundle's guest program in a function scope, with
// the config it ships with, and feeds one accepting WsFramer a head one byte under the
// ceiling with no terminator (the most it will hold for an unauthenticated peer) in slices
// of `chunk` bytes. A head that never completes never reaches ws.wasm, so the stub host
// never has to answer.
const wsHeadJS = `
"use strict";
{
  const blob = readHostBlob(new Uint8Array(bridge.hostBlob())).transport;
  const bundle = verifyBundle(sodium, blob);
  const src = bundle.guestSource;
  // The whole preamble the program reads at load; the framer never spends the HOST budget.
  const HOST = {
    identity: "00".repeat(32),
    maxOutstandingHostCalls: 256,
    maxOutstandingHostCallBytes: 16 * 1024 * 1024,
    deadlineMs: 5000,
  };
  const APP = bundle.manifest.guest.config;
  const LOCAL = { networkKey: "00".repeat(32), peers: [], admitPeers: [] };
  const host = { call: (name) => { throw new Error("ws head probe: the framer called " + name); } };
  const F = new Function("HOST", "APP", "LOCAL", "host", src +
    "\nreturn { WsFramer, MAX_WS_HANDSHAKE };")(HOST, APP, LOCAL, host);
  globalThis.__wsHead = async (chunk) => {
    const head = new Uint8Array(F.MAX_WS_HANDSHAKE - 1).fill(0x41);
    const framer = new F.WsFramer(() => Promise.resolve(), false, "");
    for (let off = 0; off < head.length; off += chunk) {
      if (!(await framer.push(head.subarray(off, off + chunk), () => {}))) {
        throw new Error("the head was refused at byte " + off);
      }
    }
    return new Uint8Array(0);
  };
}
`

func wsHeadRealm(tb testing.TB) {
	tb.Helper()
	bootRealm(tb)
	if _, err := qc.Eval("ws-head.js", wsHeadJS); err != nil {
		tb.Fatal("transport guest scope:", err)
	}
}

// wsHead feeds the head in slices of chunk bytes.
func wsHead(tb testing.TB, chunk int) {
	tb.Helper()
	if _, err := callRealm("__wsHead", 120*time.Second, qc.NewInt64(int64(chunk))); err != nil {
		tb.Fatal(err)
	}
}

// wsHeadWhole is the head's ceiling (MAX_WS_HANDSHAKE), so one push carries all of it.
const wsHeadWhole = 16 * 1024

// wsHeadAmplificationBound is how much more a 16 KiB head may cost sent one byte at a time
// than sent whole. A scan that restarts from the front costs n²/2 byte steps and measured
// ~6800x (25 s against 3.7 ms); a scan that resumes leaves only per-push overhead, linear
// in the number of pushes, ~40x for 16384 of them against one. The bound is an order of
// magnitude above the resumed cost and more than an order below the restarted one.
const wsHeadAmplificationBound = 500

// TestWsHandshakeHeadScansOnce checks a ratio (the same head both ways, in the same realm
// on the same machine), so machine speed cancels out and what is left is the shape of the
// scan: the head is scanned once, however it arrives.
func TestWsHandshakeHeadScansOnce(t *testing.T) {
	wsHeadRealm(t)
	// Best of three. The realm is shared and the machine moves work between cores, so the
	// fastest run is the least disturbed, and a minimum suits an upper-bound assertion.
	feed := func(chunk, heads int) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			for range heads {
				wsHead(t, chunk)
			}
			best = min(best, time.Since(start)/time.Duration(heads))
		}
		return best
	}
	// One whole head can fit inside a step of Windows' clock, so several are timed together.
	whole, dribbled := feed(wsHeadWhole, 16), feed(1, 1)
	if ratio := float64(dribbled) / float64(whole); ratio > wsHeadAmplificationBound {
		t.Fatalf("an upgrade head costs %v whole and %v one byte at a time — %.0f×, past the %d× a scan that resumes allows. The head-end scan is being restarted per slice, which is n²/2 byte steps of the one realm every link shares, bought by a stranger with one upgrade head.",
			whole, dribbled, ratio, wsHeadAmplificationBound)
	}
}

// BenchmarkWsHandshakeHead holds the head fixed and varies only the chunking, so the
// number it prints is the amplification.
func BenchmarkWsHandshakeHead(b *testing.B) {
	wsHeadRealm(b)
	for _, chunk := range []int{wsHeadWhole, 1024, 64, 8, 1} {
		b.Run("chunk="+strconv.Itoa(chunk), func(b *testing.B) {
			for b.Loop() {
				wsHead(b, chunk)
			}
		})
	}
}
