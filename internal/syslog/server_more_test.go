package syslog

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func startStream(t *testing.T, p *Pipeline, input string) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ServeStream(ctx, ln, p, input); close(done) }()
	return ln.Addr().String(), func() { cancel(); <-done }
}

func TestStreamFramingOverTCP(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	defer p.Close()
	addr, stop := startStream(t, p, "tcp")
	defer stop()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// newline-delimited, then octet-counted, then newline again on the same connection
	msgs := []string{"<190>Dec  4 10:00:00 a first", "<190>Dec  4 10:00:00 b second", "<190>Dec  4 10:00:00 c third"}
	fmt.Fprintf(c, "%s\n%d %s%s\r\n", msgs[0], len(msgs[1]), msgs[1], msgs[2])
	c.Close()
	got := s.wait(t, 3)
	byHost := map[string]string{}
	for _, m := range got {
		byHost[m.Host] = m.Message
		if m.Input != "tcp" || m.Source != "127.0.0.1" {
			t.Errorf("input/source: %q %q", m.Input, m.Source)
		}
	}
	if byHost["a"] != "first" || byHost["b"] != "second" || byHost["c"] != "third" {
		t.Fatalf("%v", byHost)
	}
}

func TestStreamHandlesManyConnectionsAndAbruptClose(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	defer p.Close()
	addr, stop := startStream(t, p, "tcp")
	defer stop()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			for j := 0; j < 10; j++ {
				fmt.Fprintf(c, "<190>Dec  4 10:00:00 h%d msg %d\n", i, j)
			}
			if i%2 == 0 {
				c.Write([]byte("<190>Dec  4 10:00:00 cut off mid-line")) // no newline, then reset
			}
			c.Close()
		}(i)
	}
	wg.Wait()
	got := s.wait(t, 200)
	if len(got) < 200 {
		t.Fatalf("%d", len(got))
	}
}

func TestStreamCancelClosesIdleConnections(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	defer p.Close()
	addr, stop := startStream(t, p, "tcp")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("<190>Dec  4 10:00:00 h hello\n"))
	s.wait(t, 1)
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hangs on an idle connection")
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the server must close the connection on shutdown")
	}
}

func TestUDPPacketsWithSeveralLinesAndOddSeparators(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	defer p.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	go ServeUDP(pc, p)
	defer pc.Close()
	u, _ := net.Dial("udp", pc.LocalAddr().String())
	defer u.Close()
	u.Write([]byte("<190>Dec  4 10:00:00 a one\n\n<190>Dec  4 10:00:00 b two\x00<190>Dec  4 10:00:00 c three\r\n"))
	u.Write([]byte("\n\n\x00\x00")) // only separators: nothing to deliver
	u.Write([]byte("<190>Dec  4 10:00:00 d four"))
	got := s.wait(t, 4)
	hosts := map[string]bool{}
	for _, m := range got {
		hosts[m.Host] = true
		if m.Input != "udp" {
			t.Errorf("input %q", m.Input)
		}
	}
	for _, h := range []string{"a", "b", "c", "d"} {
		if !hosts[h] {
			t.Errorf("missing %s: %v", h, hosts)
		}
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	n := len(s.got)
	s.mu.Unlock()
	if n != 4 {
		t.Fatalf("empty fragments must not become messages: %d", n)
	}
}

func TestPipelineDecodesGBKAndKeepsReceiveTime(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	defer p.Close()
	enc, _ := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("<188>Dec  4 10:00:00 sw1 \u7aef\u53e3 Gi0/1 \u5df2\u65ad\u5f00 state down"))
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	p.Line(enc, "10.0.0.7", "udp", at, false)
	m := s.wait(t, 1)[0]
	if !strings.Contains(m.Message, "\u7aef\u53e3") || !m.Received.Equal(at) || m.Source != "10.0.0.7" {
		t.Fatalf("%+v", m)
	}
}

func TestUDPQueueFullDropsAndCounts(t *testing.T) {
	block := make(chan struct{})
	var handled atomic.Int64
	p := NewPipeline(func(Message) { handled.Add(1); <-block })
	defer func() { close(block); p.Close() }()
	droppedBefore := Stats.Dropped.Load()
	// Fill workers and the queue completely, then one more must be dropped and counted rather than block.
	total := queueSize + 2*cpuCount() + 10
	accepted, dropped := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			if p.Line([]byte("<190>Dec  4 10:00:00 h x"), "1.1.1.1", "udp", time.Now(), false) {
				accepted++
			} else {
				dropped++
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a full queue must never block a UDP reader")
	}
	if dropped == 0 || Stats.Dropped.Load()-droppedBefore != int64(dropped) {
		t.Fatalf("accepted=%d dropped=%d counter=%d", accepted, dropped, Stats.Dropped.Load()-droppedBefore)
	}
}

func cpuCount() int { return runtime.NumCPU() }

func TestTCPBackpressureBlocksInsteadOfDropping(t *testing.T) {
	release := make(chan struct{})
	var handled atomic.Int64
	p := NewPipeline(func(Message) { handled.Add(1); <-release })
	line := []byte("<190>Dec  4 10:00:00 h x")
	// First wait until every worker holds one item and is stuck, then fill the queue; otherwise on a slow machine (e.g. Windows CI)
	// the queue still has room, the TCP sender never blocks, and the test false-alarms.
	p.Line(line, "1.1.1.1", "udp", time.Now(), false)
	for deadline := time.Now().Add(5 * time.Second); handled.Load() < int64(cpuCount()) && time.Now().Before(deadline); {
		p.Line(line, "1.1.1.1", "udp", time.Now(), false)
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < queueSize+cpuCount(); i++ {
		if !p.Line(line, "1.1.1.1", "udp", time.Now(), false) {
			break
		}
	}
	blocked := make(chan bool, 1)
	go func() {
		p.Line(line, "1.1.1.1", "tcp", time.Now(), true)
		blocked <- false
	}()
	select {
	case <-blocked:
		t.Fatal("a TCP sender must wait when the queue is full, not be dropped")
	case <-time.After(200 * time.Millisecond):
	}
	close(release) // workers drain, the sender proceeds
	select {
	case <-blocked:
	case <-time.After(10 * time.Second):
		t.Fatal("sender never resumed")
	}
	p.Close()
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1:514": "10.0.0.1", "[2001:db8::1]:514": "2001:db8::1", "no-port": "no-port"} {
		if got := hostOf(fakeAddr(in)); got != want {
			t.Errorf("hostOf(%q)=%q want %q", in, got, want)
		}
	}
}

type fakeAddr string

func (a fakeAddr) Network() string { return "x" }
func (a fakeAddr) String() string  { return string(a) }

func TestServeFailsWhenPortIsTaken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	defer ln.Close()
	p := NewPipeline(func(Message) {})
	defer p.Close()
	if err := Serve(context.Background(), ln.Addr().String(), p); err == nil {
		t.Fatal("binding an address that is in use must be an error")
	}
	if Stats.Up.Load() {
		t.Fatal("Up must be false when the listener never started")
	}
}
