package syslog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Two logs of one device used to be handled by two workers at once, so "up" could overtake "down":
// the port then stayed down in Logbell until its next change.
func TestLogsOfOneSourceKeepTheirOrder(t *testing.T) {
	const sources, each = 7, 3000
	var mu sync.Mutex
	last := map[string]int{}
	var wrong []string
	p := NewPipeline(func(m Message) {
		var n int
		fmt.Sscanf(m.Message, "n=%d", &n)
		mu.Lock()
		defer mu.Unlock()
		if n != last[m.Source]+1 {
			wrong = append(wrong, fmt.Sprintf("%s: %d after %d", m.Source, n, last[m.Source]))
		}
		last[m.Source] = n
	})
	var wg sync.WaitGroup
	for i := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 1; n <= each; n++ {
				p.Line([]byte(fmt.Sprintf("<190>Dec  4 10:00:00 sw app: n=%d", n)), fmt.Sprintf("10.0.0.%d", i), "tcp", time.Now(), true)
			}
		}()
	}
	wg.Wait()
	p.Close()
	if len(wrong) > 0 {
		t.Fatalf("%d logs out of order, first: %s", len(wrong), wrong[0])
	}
	for i := range sources {
		if got := last[fmt.Sprintf("10.0.0.%d", i)]; got != each {
			t.Fatalf("source %d: %d of %d logs handled", i, got, each)
		}
	}
}

func TestLaneReusesItsSliceWithoutKeepingOldLogs(t *testing.T) {
	l := newLanes(1)[0]
	l.push(raw{src: "a"})
	l.push(raw{src: "b"})
	first := l.take(nil)
	if len(first) != 2 || first[0].src != "a" || first[1].src != "b" {
		t.Fatalf("%+v", first)
	}
	l.push(raw{src: "c"})
	second := l.take(first)
	if len(second) != 1 || second[0].src != "c" || first[0].src != "" {
		t.Fatalf("second %+v, first %+v", second, first)
	}
	l.push(raw{src: "d"})
	l.close()
	if left := l.take(make([]raw, 0, 5000)); len(left) != 1 || left[0].src != "d" {
		t.Fatalf("what is waiting at close must still be handled: %+v", left)
	}
	if end := l.take(nil); len(end) != 0 {
		t.Fatalf("%+v", end)
	}
	if cap(l.items) != 0 {
		t.Fatal("a slice grown in a burst must be released")
	}
}

// flaky fails a few times before it hands over what it wraps.
type flakyListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	failing := l.fails > 0
	l.fails--
	l.mu.Unlock()
	if failing {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// Running out of file descriptors for a moment used to end TCP and TLS reception until a restart.
func TestAFailedAcceptDoesNotEndReception(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, ch := collectPipeline()
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeStream(ctx, &flakyListener{Listener: ln, fails: 3}, p, "tcp") }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintln(conn, "<13>Dec  4 10:00:01 core-sw1 app: still here")
	if m := recv(t, ch); m.Input != "tcp" || m.Host != "core-sw1" {
		t.Fatalf("%+v", m)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type flakyPacketConn struct {
	net.PacketConn
	fails int
}

func (c *flakyPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.fails > 0 {
		c.fails--
		return 0, nil, &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}
	}
	return c.PacketConn.ReadFrom(b)
}

func TestAFailedReadDoesNotEndUDPReception(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, ch := collectPipeline()
	defer p.Close()
	done := make(chan struct{})
	go func() { ServeUDP(&flakyPacketConn{PacketConn: pc, fails: 3}, p); close(done) }()
	conn, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "<13>Dec  4 10:00:01 core-sw1 app: still here")
	if m := recv(t, ch); m.Input != "udp" || m.Host != "core-sw1" {
		t.Fatalf("%+v", m)
	}
	pc.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the socket must end the reader")
	}
}

func TestBackoffGrowsAndStartsOver(t *testing.T) {
	var b backoff
	b.wait("test", errors.New("x"))
	b.wait("test", errors.New("x"))
	if b.pause != 10*time.Millisecond || b.logged.IsZero() {
		t.Fatalf("%+v", b)
	}
	b.reset()
	b.wait("test", errors.New("x"))
	if b.pause != 5*time.Millisecond {
		t.Fatalf("%+v", b)
	}
}
