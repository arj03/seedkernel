// The TCP socket primitive: a raw byte duplex (sockChannel) with no message boundaries.
// Framing, handshake and routing are the transport bundle's, reached via __net (net.go).
package main

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync"
	"time"
)

// ───────────────────────── RawLink: a byte duplex ──────────────────────────────

// sockChannel is a RawLink (services/socket-seam.ts): each delivery is an arbitrary slice
// of the stream, the reader's buffer, lent to onMsg until it gives a token on the channel
// it is handed with it (copied). It owns one socket, a reader and a writer goroutine. send
// only queues, so a peer that stops draining never blocks the loop goroutine; the FIFO also
// buffers pre-connect sends.
type sockChannel struct {
	onMsg   func([]byte, chan<- struct{})
	onClose func()

	mu         sync.Mutex
	conn       net.Conn // set once, under mu, before the reader/writer start
	queue      [][]byte // sends awaiting the writer, in order
	queued     int      // bytes held in queue, reported by buffered()
	dead       bool
	lingering  bool // closed gracefully: the writer fires onClose once the socket is shut
	closeGrace time.Duration
	cancelDial context.CancelFunc // aborts a connect in flight; nil on an accepted socket

	wake     chan struct{} // cap 1: nudges the writer; coalesces bursts
	readGate chan struct{} // one token permits one socket read
	// A token once the last read is out of the buffer the next one fills. The read token
	// cannot stand in for it: the realm may resume a socket while its last read is still
	// on its way to the realm.
	copied chan struct{}
}

func newSockChannel(onMsg func([]byte, chan<- struct{}), onClose func(), closeGrace time.Duration) *sockChannel {
	c := &sockChannel{onMsg: onMsg, onClose: onClose, closeGrace: closeGrace,
		wake: make(chan struct{}, 1), readGate: make(chan struct{}, 1), copied: make(chan struct{}, 1)}
	c.readGate <- struct{}{} // the first read may start immediately
	c.copied <- struct{}{}
	return c
}

// newDialChannel returns a channel that connects in the background; sends queue until then.
// network is "tcp", or "unix" for a local socket.
func newDialChannel(network, addr string, onMsg func([]byte, chan<- struct{}), onClose func(), closeGrace time.Duration) *sockChannel {
	c := newSockChannel(onMsg, onClose, closeGrace)
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelDial = cancel
	go func() {
		// Kernel-default socket buffers: setting SO_RCVBUF/SO_SNDBUF disables autotuning. No
		// timeout of its own: a dial that never connects never reads, and the host's
		// silent-socket deadline (host/platform.ts `tcpChannels`) closes the channel, which
		// cancels ctx.
		conn, err := (&net.Dialer{KeepAlive: -1}).DialContext(ctx, network, addr)
		if err != nil {
			c.fail()
			return
		}
		c.mu.Lock()
		if c.dead { // closed before the dial landed
			c.mu.Unlock()
			conn.Close()
			return
		}
		c.conn = conn
		c.mu.Unlock()
		go c.writeLoop()
		c.readLoop()
	}()
	return c
}

// newInboundChannel wraps an accepted socket; the caller starts readLoop once the JS
// channel is registered.
func newInboundChannel(conn net.Conn, onMsg func([]byte, chan<- struct{}), onClose func(), closeGrace time.Duration) *sockChannel {
	c := newSockChannel(onMsg, onClose, closeGrace)
	c.conn = conn
	go c.writeLoop()
	return c
}

// sendBufs holds large send buffers between sends: a fresh one for each was faulted in and
// collected every time. Small sends allocate, so none of them sits in a large buffer.
var sendBufs sync.Pool

const pooledSend = 64 << 10

// sendCopy is a copy of b for send, which recycles it once it is written.
func sendCopy(b []byte) []byte {
	if len(b) >= pooledSend {
		if buf, _ := sendBufs.Get().(*[]byte); buf != nil && cap(*buf) >= len(b) {
			return append((*buf)[:0], b...)
		}
	}
	return append([]byte(nil), b...)
}

// send queues bytes for the writer and takes ownership of them. A send on a dead channel
// is dropped. There is no refusal here: `LinkOutboundOwner` (services/link.ts)
// bounds a link against buffered() before it sends.
func (c *sockChannel) send(bytes []byte) {
	c.mu.Lock()
	if c.dead {
		c.mu.Unlock()
		return
	}
	c.queue = append(c.queue, bytes)
	c.queued += len(bytes)
	c.mu.Unlock()
	give(c.wake)
	// Let the woken writer put the frame on the wire now (~10% round-trip latency).
	runtime.Gosched()
}

// buffered is the bytes accepted by send whose conn.Write has not completed.
func (c *sockChannel) buffered() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.queued
}

// waitReadable parks for the read token and the buffer, and reports whether the channel is
// still alive.
func (c *sockChannel) waitReadable() bool {
	<-c.readGate
	<-c.copied
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.dead
}

// resume returns the read token, once a delivery's realm turn has settled; until then
// excess bytes stay in the socket's receive window.
func (c *sockChannel) resume() { give(c.readGate) }

// give puts a token in ch unless one is already there.
func give(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// writeLoop is the channel's sole writer, draining the queue in order. It exits once the
// channel is dead and the queue empty; a graceful close leaves the queue to flush, and the
// peer to close its side, under closeGrace.
func (c *sockChannel) writeLoop() {
	for {
		c.mu.Lock()
		if len(c.queue) == 0 {
			if c.dead {
				lingering := c.lingering
				c.mu.Unlock()
				// FIN, then read to the peer's: a socket shut over unread bytes resets the
				// connection, and the peer loses what was just flushed to it.
				if half, ok := c.conn.(interface{ CloseWrite() error }); ok && lingering && half.CloseWrite() == nil {
					io.Copy(io.Discard, c.conn)
				}
				c.conn.Close()
				if lingering {
					c.onClose()
				}
				return
			}
			c.mu.Unlock()
			<-c.wake
			continue
		}
		// Take the whole backlog, for one writev.
		batch := c.queue
		c.queue = nil
		c.mu.Unlock()
		n := c.writeMsgs(batch)
		c.mu.Lock()
		// The batch counts in buffered() until written. A hard close may already have
		// zeroed it.
		if c.queued >= n {
			c.queued -= n
		}
		c.mu.Unlock()
	}
}

// terminate is the channel's one dead transition; the first of close/fail wins. flush
// leaves the queue to drain under closeGrace; notify fires onClose, for the error path.
// A flush fires it too, once the socket is shut: the owner counts the socket until then.
func (c *sockChannel) terminate(flush, notify bool) {
	c.mu.Lock()
	if c.dead {
		c.mu.Unlock()
		return
	}
	c.dead = true
	c.lingering = flush && c.conn != nil
	// Nothing connected has nothing to flush, so it is gone now. A close runs on the loop
	// goroutine, whose own queue onClose posts to, so it is told from another.
	gone := flush && c.conn == nil
	// Before connect no writer will start, so nothing flushes.
	if !flush || c.conn == nil {
		c.queue, c.queued = nil, 0
	}
	conn := c.conn
	c.mu.Unlock()
	// A nil conn is a dial in flight: cancelling ends it, and one that lands anyway closes
	// its conn on seeing dead.
	if c.cancelDial != nil {
		c.cancelDial()
	}
	if conn != nil {
		if flush {
			conn.SetDeadline(time.Now().Add(c.closeGrace))
		} else {
			conn.Close() // also unblocks a writer mid-Write
		}
	}
	give(c.wake)
	c.resume()
	give(c.copied)
	if notify {
		c.onClose()
	} else if gone {
		go c.onClose()
	}
}

func (c *sockChannel) close(graceful bool) { c.terminate(graceful, false) }
func (c *sockChannel) fail()               { c.terminate(false, true) }

// writeMsgs writes a batch verbatim and returns its byte total.
func (c *sockChannel) writeMsgs(batch [][]byte) int {
	total := 0
	for _, b := range batch {
		total += len(b)
	}
	var err error
	if len(batch) == 1 {
		_, err = c.conn.Write(batch[0])
	} else {
		// net.Buffers consumes its slice, so not the batch itself.
		bufs := append(net.Buffers(nil), batch...)
		_, err = bufs.WriteTo(c.conn)
	}
	if err != nil {
		c.fail()
	}
	for _, b := range batch {
		if cap(b) >= pooledSend {
			sendBufs.Put(&b)
		}
	}
	return total
}

// A read's buffer grows from readMin up to readMax while reads fill it: the socket is not
// read while a delivery's realm turn runs, so a streaming peer's bytes queue in the kernel,
// and one turn then takes them all where a fixed 64 KiB read took one turn per 64 KiB.
// A read that fills under a quarter of it halves it again.
const readMin, readMax = 64 << 10, 1 << 20

func (c *sockChannel) readLoop() {
	chunk := make([]byte, readMin)
	conn := c.conn
	for {
		if !c.waitReadable() {
			return
		}
		// Go's sockets answer bytes or an error: poll.FD reads one or the other, and netFD
		// turns a zero read into io.EOF.
		n, err := conn.Read(chunk)
		if err != nil {
			c.fail()
			return
		}
		c.onMsg(chunk[:n], c.copied)
		if n == len(chunk) && n < readMax {
			chunk = make([]byte, 2*n)
		} else if n < len(chunk)/4 && len(chunk) > readMin {
			chunk = make([]byte, len(chunk)/2)
		}
	}
}
