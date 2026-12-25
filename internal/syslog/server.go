package syslog

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Counters are receive statistics for the monitoring page. Drops must be counted, never silent.
type Counters struct {
	Received      atomic.Int64 // logs received (all receive methods combined)
	Dropped       atomic.Int64 // logs dropped when the processing queue is full (only UDP-like receivers drop)
	KernelDropped atomic.Int64 // UDP packets the system discarded before they could be read (Linux only)
	Filtered      atomic.Int64 // logs actively filtered out by drop rules
	Queue         atomic.Int64 // currently queued
	Unrecognized  atomic.Int64 // unrecognized-format count
	Up            atomic.Bool  // whether the Syslog listener is healthy
	TLSUp         atomic.Bool  // whether the Syslog over TLS listener is healthy
}

// QueueCap is the processing queue capacity; health checks judge backlog by it.
const QueueCap = queueSize

// Stats are the global receive statistics.
var Stats Counters

const (
	queueSize = 65536
	// queueBytes caps the raw bytes waiting in the processing queue (see Budget). When full, TCP waits and UDP drops and counts.
	queueBytes = 64 << 20
	udpBuffer  = 16 << 20 // UDP receive buffer, absorbs bursts (e.g. the log storm when a device reboots)
)

type raw struct {
	b     []byte // raw log; counted into Pipeline.bytes by rawCost while queued
	src   string
	input string
	at    time.Time
}

// Pipeline is the processing queue shared by all receive methods: receiver goroutines only enqueue, several workers
// parse in parallel and call handle. Logs of one source are handled one after the other, in the order received.
type Pipeline struct {
	lanes   []*lane
	slots   *Budget // number of logs waiting
	handle  func(Message)
	wg      sync.WaitGroup
	mu      sync.RWMutex // guards closed: no enqueueing after close
	closed  bool
	bytes   *Budget
	Unknown *Unrecognized
	Drop    func(Message) bool // returning true drops it directly, counted neither as unrecognized nor stored
}

// rawCost is the bytes one queued raw log occupies: the content plus the raw struct and source string overhead.
func rawCost(r raw) int64 { return int64(len(r.b)+len(r.src)) + 96 }

// NewPipeline starts the workers. handle is called concurrently for different sources and must be concurrency-safe.
func NewPipeline(handle func(Message)) *Pipeline {
	p := &Pipeline{lanes: newLanes(runtime.NumCPU()), handle: handle, bytes: NewBudget(queueBytes), slots: NewBudget(queueSize), Unknown: NewUnrecognized()}
	for _, l := range p.lanes {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for batch := l.take(nil); len(batch) > 0; batch = l.take(batch) {
				for _, r := range batch {
					p.process(r)
				}
			}
		}()
	}
	return p
}

func (p *Pipeline) process(r raw) {
	Stats.Queue.Add(-1)
	p.bytes.Give(rawCost(r))
	p.slots.Give(1)
	m := Parse(Decode(r.b), r.src, r.at)
	m.Input = r.input
	if p.Drop != nil && p.Drop(m) {
		Stats.Filtered.Add(1)
		return
	}
	if !m.Recognized() {
		Stats.Unrecognized.Add(1)
		p.Unknown.Add(m)
	}
	p.handle(m)
}

// Close stops receiving and returns after queued logs are processed. Logs submitted afterwards are ignored.
func (p *Pipeline) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		for _, l := range p.lanes {
			l.close()
		}
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Pipeline) put(r raw, block bool) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return false
	}
	Stats.Received.Add(1)
	cost := rawCost(r)
	if !p.bytes.Take(cost, block) { // block is for reliable transports: waiting here is backpressure
		Stats.Dropped.Add(1)
		return false
	}
	if !p.slots.Take(1, block) {
		p.bytes.Give(cost)
		Stats.Dropped.Add(1)
		return false
	}
	Stats.Queue.Add(1)
	laneOf(p.lanes, r.src).push(r)
	return true
}

// Line submits one raw log. With block true a full queue waits (TCP); otherwise it drops and counts (UDP).
func (p *Pipeline) Line(b []byte, src, input string, at time.Time, block bool) bool {
	return p.put(raw{b: append([]byte(nil), b...), src: src, input: input, at: at}, block)
}

// Listen binds the Syslog UDP and TCP ports together. Split out so startup first confirms the ports are usable,
// before side-effecting steps like creating the admin: if a port cannot bind it errors at once, instead of printing a temporary password and then exiting.
func Listen(addr string) (net.PacketConn, net.Listener, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close() // nothing was received yet; the listen error is returned
		return nil, nil, err
	}
	if u, ok := pc.(*net.UDPConn); ok {
		if err := u.SetReadBuffer(udpBuffer); err != nil {
			log.Printf("cannot set the UDP receive buffer: %v", err)
		}
		warnSmallBuffer()
	}
	return pc, ln, nil
}

// Serve listens for Syslog on UDP and TCP together, returning when ctx ends.
func Serve(ctx context.Context, addr string, p *Pipeline) error {
	pc, ln, err := Listen(addr)
	if err != nil {
		return err
	}
	return ServeListeners(ctx, addr, pc, ln, p)
}

// ServeListeners receives Syslog on already-bound UDP/TCP listeners, returning when ctx ends.
func ServeListeners(ctx context.Context, addr string, pc net.PacketConn, ln net.Listener, p *Pipeline) error {
	go func() { <-ctx.Done(); _ = pc.Close() }() // closing unblocks the read loop at shutdown
	log.Printf("Syslog receiver started: udp/tcp %s (%d parsing goroutines)", addr, runtime.NumCPU())
	Stats.Up.Store(true)
	defer Stats.Up.Store(false)
	go ServeUDP(pc, p)
	return ServeStream(ctx, ln, p, "tcp")
}

// ServeUDP reads UDP Syslog until the socket is closed. A failed read does not end reception:
// Windows, for one, reports an earlier reply that could not be delivered as an error of the next read.
func ServeUDP(pc net.PacketConn, p *Pipeline) {
	buf := make([]byte, 64*1024)
	var trouble backoff
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			trouble.wait("Syslog UDP reception", err)
			continue
		}
		trouble.reset()
		src, now := hostOf(raddr), time.Now()
		// some devices put several logs in one UDP packet (separated by newline or \0)
		for _, l := range bytes.FieldsFunc(buf[:n], func(r rune) bool { return r == '\n' || r == 0 }) {
			if l = trimEnd(l); len(l) > 0 {
				p.Line(l, src, "udp", now, false)
			}
		}
	}
}

// backoff paces retries of an operation that keeps failing, and reports it at most once a minute.
type backoff struct {
	pause  time.Duration
	logged time.Time
}

func (b *backoff) wait(what string, err error) {
	if time.Since(b.logged) >= time.Minute {
		b.logged = time.Now()
		log.Printf("%s: %v; trying again", what, err)
	}
	b.pause = min(max(2*b.pause, 5*time.Millisecond), time.Second)
	time.Sleep(b.pause)
}

func (b *backoff) reset() { b.pause = 0 }

// streamIdleTimeout is how long a stream Syslog (TCP/TLS) connection may stay silent. A quiet device can
// have nothing to say for hours, and one that is cut off loses the first log it sends afterwards.
// A peer that is gone is noticed much sooner by TCP keepalive, which Go enables on accepted connections.
var streamIdleTimeout = 24 * time.Hour

// ServeStream receives Syslog on a stream listener, supporting newline framing and RFC6587 length prefixes. Returns when ctx ends.
func ServeStream(ctx context.Context, ln net.Listener, p *Pipeline, input string) error {
	return serveConns(ctx, ln, p, input, func(c net.Conn) (string, bool) { return hostOf(c.RemoteAddr()), true })
}

// serveConns accepts stream connections until ctx ends or the listener is closed. identify names the
// sender of a new connection, or refuses it. A failed accept, such as running out of file
// descriptors for a moment, must not end reception for good.
func serveConns(ctx context.Context, ln net.Listener, p *Pipeline, input string, identify func(net.Conn) (string, bool)) error {
	go func() { <-ctx.Done(); _ = ln.Close() }() // closing unblocks Accept at shutdown
	var conns sync.WaitGroup
	defer conns.Wait()
	lim := newConnLimiter(maxStreamConns, maxStreamConnsPerIP)
	var trouble backoff
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			trouble.wait("Syslog "+input+" connections cannot be accepted", err)
			continue
		}
		trouble.reset()
		release, ok := lim.admit(c)
		if !ok {
			continue
		}
		conns.Add(1)
		go func(c net.Conn) {
			defer conns.Done()
			defer release()
			defer func() { _ = c.Close() }()                         // the reader is done with the connection
			stop := context.AfterFunc(ctx, func() { _ = c.Close() }) // unblocks the read at shutdown
			defer stop()
			src, ok := identify(c)
			if !ok {
				return
			}
			f := NewFrameReader(c)
			for {
				_ = c.SetReadDeadline(time.Now().Add(streamIdleTimeout)) // silent connections are dropped eventually
				b, err := f.Next()
				if err != nil {
					return
				}
				if len(b) > 0 {
					p.Line(b, src, input, time.Now(), true)
				}
			}
		}(c)
	}
}

func hostOf(a net.Addr) string {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}
