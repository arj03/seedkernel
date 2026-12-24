package main

// Direct tests for sockChannel (tcp.go/net.go): the outbound queue and its accounting,
// the close-vs-fail split, and the dial lifecycle, which the end-to-end transport tests
// cannot reach (a deliberate close mid-flush, the dial races).
//
// net.Pipe gives each test a real net.Conn with deadlines but no ports: a channel
// wraps one end and the test plays the peer on the other.

import (
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testCloseGrace = time.Second

func newTestInboundChannel(conn net.Conn, onMsg func([]byte), onClose func()) *sockChannel {
	return newInboundChannel(conn, func(b []byte, copied chan<- struct{}) {
		onMsg(append([]byte(nil), b...))
		give(copied)
	}, onClose, testCloseGrace)
}

func newTestDialChannel(addr string, onMsg func([]byte), onClose func()) *sockChannel {
	return newDialChannel("tcp", addr, func(b []byte, copied chan<- struct{}) {
		onMsg(append([]byte(nil), b...))
		give(copied)
	}, onClose, testCloseGrace)
}

func waitOn(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out: " + what)
	}
}

// TestSockChannelRoundTrip pushes bytes both ways over one pipe: peer to readLoop to
// onMsg, and send to writer to peer. It checks the raw byte duplex contract (no framing,
// ownership of delivered slices, queue-then-flush order).
func TestSockChannelRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	in := make(chan []byte, 1)
	c := newTestInboundChannel(c1, func(b []byte) { in <- b }, func() {})
	go c.readLoop()

	if _, err := c2.Write([]byte("inbound")); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-in:
		if string(b) != "inbound" {
			t.Fatalf("inbound frame = %q, want %q", b, "inbound")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("inbound frame was never delivered to onMsg")
	}

	c.send([]byte("outbound"))
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatal("outbound frame never reached the peer:", err)
	}
	if string(buf[:n]) != "outbound" {
		t.Fatalf("outbound frame = %q, want %q", buf[:n], "outbound")
	}
	c.close(false)
}

// TestSockChannelReadBackpressure checks the native half of the realm-queue bound: one
// delivered read pauses the socket until the JS driver has finished that realm turn and
// resumes it. The second write must stay in net.Pipe, not become another host event
// queued behind the first.
func TestSockChannelReadBackpressure(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	in := make(chan string, 2)
	c := newTestInboundChannel(c1, func(b []byte) { in <- string(b) }, func() {})
	go c.readLoop()

	if _, err := c2.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-in:
		if got != "first" {
			t.Fatalf("first read = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first read was never delivered")
	}

	secondWrite := make(chan error, 1)
	go func() { _, err := c2.Write([]byte("second")); secondWrite <- err }()
	select {
	case got := <-in:
		t.Fatalf("read %q arrived before resume", got)
	case <-time.After(100 * time.Millisecond):
	}

	c.resume()
	select {
	case got := <-in:
		if got != "second" {
			t.Fatalf("second read = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second read was never delivered after resume")
	}
	if err := <-secondWrite; err != nil {
		t.Fatal(err)
	}
	c.close(false)
}

// The realm may resume a socket while its last read is still queued for the loop: a link's
// pause(false) does. That read is the reader's buffer until the loop copies it, so the read
// the resume lets through must not land in it.
func TestResumeBeforeQueuedReadIsCopied(t *testing.T) {
	bootRealm(t)
	port := evalString(t, `globalThis.__reads = []; globalThis.__sock = 0;
		__net.install(1000, {
			deliver: (id, b) => { __reads.push(String.fromCharCode(...new Uint8Array(b))); },
			closed: () => {},
			accept: (port, id) => { __sock = id; },
		});
		String(__net.listen("127.0.0.1", 0))`)
	peer, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := peer.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	// The accept starts the reader, which reads "first" and queues its delivery.
	(<-el.tasks)()
	for i := 0; len(el.tasks) == 0; i++ {
		if i == 500 {
			t.Fatal("the first read was never queued")
		}
		time.Sleep(10 * time.Millisecond)
	}
	evalString(t, `__net.resume(__sock), ''`)
	if _, err := peer.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // room for the read the resume lets through
	deadline := time.After(5 * time.Second)
	for evalString(t, `String(__reads.length)`) != "2" {
		select {
		case task := <-el.tasks:
			task()
		case <-deadline:
			t.Fatalf("reads %s, want two", evalString(t, `JSON.stringify(__reads)`))
		}
	}
	if got := evalString(t, `JSON.stringify(__reads)`); got != `["first","second"]` {
		t.Fatalf("reads %s, want first then second", got)
	}
}

// TestSockChannelCloseFlushesQueuedSends checks the local close contract: queued sends
// drain to the peer before the socket closes, and onClose fires once it has.
func TestSockChannelCloseFlushesQueuedSends(t *testing.T) {
	c1, c2 := net.Pipe()
	onClosed := make(chan struct{}, 2)
	c := newTestInboundChannel(c1, func([]byte) {}, func() { onClosed <- struct{}{} })
	c.send([]byte("first"))
	c.send([]byte("second"))
	c.close(true)

	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	var got []byte
	buf := make([]byte, 64)
	for {
		n, err := c2.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF || err == io.ErrClosedPipe {
				break
			}
			t.Fatal("drain:", err)
		}
	}
	if string(got) != "firstsecond" {
		t.Fatalf("close() must flush queued sends, peer got %q", got)
	}
	select {
	case <-onClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("a graceful close() must fire onClose once the socket is shut")
	}
	select {
	case <-onClosed:
		t.Fatal("onClose fired twice")
	case <-time.After(50 * time.Millisecond):
	}
}

// TestSockChannelGracefulCloseOverUnreadInput closes gracefully while the peer's bytes wait
// unread, as a peer still uploading leaves them. A socket shut over unread bytes resets the
// connection, and the peer loses what was flushed to it. Real TCP, which net.Pipe has no
// resets to stand in for.
func TestSockChannelGracefulCloseOverUnreadInput(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const size = 4 << 20
	for i := 0; i < 5; i++ {
		peer, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		onClosed := make(chan struct{})
		c := newTestInboundChannel(conn, func([]byte) {}, func() { close(onClosed) })
		if _, err := peer.Write(make([]byte, 100_000)); err != nil {
			t.Fatal(err)
		}
		c.send(make([]byte, size))
		c.close(true)
		time.Sleep(20 * time.Millisecond) // the peer reads late, after a reset would have landed
		if n, err := io.Copy(io.Discard, peer); n != size || err != nil {
			t.Fatalf("the peer read %d of %d flushed bytes: %v", n, size, err)
		}
		peer.Close()
		waitOn(t, onClosed, "a graceful close() must fire onClose once the socket is shut")
	}
}

// TestSockChannelNonGracefulCloseDropsQueuedSends is the other close mode: bytes still
// blocked in the writer are discarded and the socket closes immediately.
func TestSockChannelNonGracefulCloseDropsQueuedSends(t *testing.T) {
	c1, c2 := net.Pipe()
	var onClosed atomic.Int32
	c := newTestInboundChannel(c1, func([]byte) {}, func() { onClosed.Add(1) })
	c.send([]byte("must-not-flush"))
	c.close(false)

	c2.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, err := c2.Read(buf)
	if n != 0 || (err != io.EOF && err != io.ErrClosedPipe) {
		t.Fatalf("non-graceful close delivered %q, err=%v; want no bytes and EOF", buf[:n], err)
	}
	if onClosed.Load() != 0 {
		t.Fatal("a deliberate non-graceful close must not fire onClose")
	}
}

// TestSockChannelBufferedReportsQueue checks the backlog the native RawLink reports to the
// host's outbound accounting. No writer is started, so every byte stays queued until a
// non-graceful close drops it.
func TestSockChannelBufferedReportsQueue(t *testing.T) {
	c := &sockChannel{wake: make(chan struct{}, 1)}
	c.send([]byte("first"))
	c.send([]byte("second"))
	if got := c.buffered(); got != len("firstsecond") {
		t.Fatalf("buffered = %d, want %d queued bytes", got, len("firstsecond"))
	}
	c.close(false)
	if got := c.buffered(); got != 0 {
		t.Fatalf("buffered after non-graceful close = %d, want 0", got)
	}
}

// TestSockChannelBufferedIncludesBlockedWrite checks the handoff: taking a slice off the Go
// queue does not release its bytes from buffered() while conn.Write still holds it.
func TestSockChannelBufferedIncludesBlockedWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	c := newTestInboundChannel(c1, func([]byte) {}, func() {})
	payload := []byte("blocked")
	c.send(payload)

	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		popped := len(c.queue) == 0
		c.mu.Unlock()
		if popped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer never popped the queued slice")
		}
		time.Sleep(time.Millisecond)
	}
	if got := c.buffered(); got != len(payload) {
		t.Fatalf("buffered during blocked Write = %d, want %d", got, len(payload))
	}

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for c.buffered() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("completed Write did not release buffered bytes")
		}
		time.Sleep(time.Millisecond)
	}
	c.close(false)
}

// TestSockChannelDialFailureFiresOnClose covers the dial-error path: a background
// dial that cannot connect fails the channel, and onClose is how the owner learns.
func TestSockChannelDialFailureFiresOnClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // now nothing listens: the dial must fail

	onClosed := make(chan struct{}, 1)
	c := newTestDialChannel(addr, func([]byte) {}, func() { onClosed <- struct{}{} })
	waitOn(t, onClosed, "a failed dial must fire onClose")
	c.send([]byte("x")) // dead: dropped without a panic
}

// TestSockChannelCloseWhileDialing checks the pre-connect non-graceful close: whichever
// side wins the race, queued sends are dropped, a local close never fires onClose, and the
// connection the dial produced always ends up closed.
func TestSockChannelCloseWhileDialing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var onClosed atomic.Int32
	c := newTestDialChannel(ln.Addr().String(), func([]byte) {}, func() { onClosed.Add(1) })
	c.send([]byte("queued")) // buffers pre-connect; the non-graceful close drops it
	c.close(false)

	// Cancelled in time, the dial never connects; landed first, it sees dead and closes the
	// fresh conn.
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
	conn, err := ln.Accept()
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		conn = nil
	} else if err != nil {
		t.Fatal(err)
	}
	for conn != nil {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := conn.Read(make([]byte, 16))
		if err == io.EOF || err == io.ErrClosedPipe {
			break
		}
		if err != nil {
			t.Fatal("the conn the channel dialed must end up closed after close():", err)
		}
	}
	if onClosed.Load() != 0 {
		t.Fatal("a deliberate close() while dialing must not fire onClose")
	}
}

// TestSockChannelCloseCancelsDial checks that closing a channel whose dial never connects
// ends the dial, rather than leaving its goroutine and fd until the OS gives up (~2 min).
// 192.0.2.1 is TEST-NET-1, which is never routed; on a machine with no route at all the
// dial fails at once and the test passes trivially. It looks for a dial in progress, since an
// earlier test may have left a connected channel's goroutines running.
func TestSockChannelCloseCancelsDial(t *testing.T) {
	c := newTestDialChannel("192.0.2.1:9", func([]byte) {}, func() {})
	time.Sleep(50 * time.Millisecond) // let the dial start
	c.close(false)
	deadline := time.Now().Add(2 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		if !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "DialContext") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the dial outlived the channel's close")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSockChannelPeerCloseFiresOnClose covers the error-teardown path: the read loop
// hitting an error on the socket fails the channel, and onClose fires exactly once.
func TestSockChannelPeerCloseFiresOnClose(t *testing.T) {
	c1, c2 := net.Pipe()
	onClosed := make(chan struct{}, 1)
	c := newTestInboundChannel(c1, func([]byte) {}, func() { onClosed <- struct{}{} })
	go c.readLoop()
	c2.Close() // the peer tears down
	waitOn(t, onClosed, "a peer close must fire onClose")
	c.fail() // idempotent
	if len(onClosed) != 0 {
		t.Fatal("fail() fired onClose twice")
	}
}

// TestSockChannelCloseFailRace exercises the close/fail split from many goroutines: the
// dead flag must settle the channel once (at most one onClose, no panic, no hang) however
// the races interleave.
func TestSockChannelCloseFailRace(t *testing.T) {
	c1, c2 := net.Pipe()
	var onClosed atomic.Int32
	c := newTestInboundChannel(c1, func([]byte) {}, func() { onClosed.Add(1) })
	go c.readLoop()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); c.close(false) }()
		go func() { defer wg.Done(); c.fail() }()
	}
	wg.Wait()

	c2.Close() // a read-loop error lands after the race; it must not add an onClose
	for i := 0; i < 50 && onClosed.Load() < 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := onClosed.Load(); n > 1 {
		t.Fatalf("onClose fired %d times across close/fail races", n)
	}
	c.mu.Lock()
	dead := c.dead
	c.mu.Unlock()
	if !dead {
		t.Fatal("the channel must be dead after close/fail")
	}
}

// boot() can be called repeatedly; each call releases the previous engines. The network
// must be released too: a listener nothing closes keeps its fd and its accept goroutine,
// and the readers behind it post into a loop that no longer runs.
func TestShutdownClosesTheNetwork(t *testing.T) {
	before := runtime.NumGoroutine()
	const boots = 3
	for i := 0; i < boots; i++ {
		bootRealm(t)
		// Through __net itself, so the accept goroutine under test is the real one.
		evalString(t, `String(__net.listen("127.0.0.1", 0))`)
	}
	shutdown()
	// The accept goroutines end when Accept() returns ErrClosed, which is not synchronous
	// with the Close() that causes it.
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("shutdown left %d goroutines running (%d before %d boots, %d after)",
			after-before, before, boots, after)
	}
}

// A node whose listener cannot bind fails its boot with the OS's reason (the error Go's
// net.Listen gives for that address), passed through the shim and the shared boot, so the
// operator sees why, not just that the bind failed.
func TestNodeBindFailureCarriesTheReason(t *testing.T) {
	bootRealm(t)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen:", err)
	}
	defer held.Close()
	_, want := net.Listen("tcp", held.Addr().String())
	if want == nil {
		t.Fatal("a second bind on a held port succeeded; the test needs it refused")
	}
	_, err = startNode(nodeConfig{
		KeyHex: testKeyHex(t),
		Listen: &hostPort{Host: "127.0.0.1", Port: held.Addr().(*net.TCPAddr).Port},
	})
	if err == nil || !strings.Contains(err.Error(), want.Error()) {
		t.Fatalf("boot on a held port: err = %v, want the OS's reason %q", err, want)
	}
}
