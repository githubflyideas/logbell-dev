package syslog

import (
	"net"
	"testing"
	"time"
)

func TestConnLimiterCountsPerSourceAndInTotal(t *testing.T) {
	l := newConnLimiter(5, 2)
	var rels []func()
	take := func(ip string) bool {
		rel, ok := l.acquire(ip)
		if ok {
			rels = append(rels, rel)
		}
		return ok
	}
	for i := 0; i < 2; i++ {
		if !take("a") {
			t.Fatal("two connections from one source must fit")
		}
	}
	if take("a") {
		t.Fatal("a third connection from the same source must be refused")
	}
	for _, ip := range []string{"b", "b", "c"} {
		if !take(ip) {
			t.Fatal("other sources must not be affected by a")
		}
	}
	if take("d") {
		t.Fatal("the overall limit must apply across sources")
	}
	rels[0]() // a closes one
	if !take("d") {
		t.Fatal("a's slot was freed, so one more source must fit")
	}
}

func TestConnLimiterReleaseIsExactlyOnceAndFreesTheSlot(t *testing.T) {
	l := newConnLimiter(2, 1)
	rel, ok := l.acquire("a")
	if !ok {
		t.Fatal()
	}
	rel()
	rel() // calling twice must not free someone else's slot
	r2, ok := l.acquire("a")
	if !ok {
		t.Fatal("slot not freed")
	}
	if _, ok := l.acquire("a"); ok {
		t.Fatal("double release freed a slot that was still in use")
	}
	r2()
	if len(l.perIP) != 0 || l.total != 0 {
		t.Fatalf("bookkeeping leaked: %v %d", l.perIP, l.total)
	}
}

// A client that never disconnects can open at most maxStreamConnsPerIP connections; the rest are closed at once,
// and a normal device is accepted again as soon as a slot frees up.
func TestStreamServerRefusesConnectionsBeyondPerSourceLimit(t *testing.T) {
	var got int
	p := NewPipeline(func(Message) { got++ })
	addr, stop := startStream(t, p, "tcp")
	defer stop()
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for i := 0; i < maxStreamConnsPerIP; i++ {
		open = append(open, dial())
	}
	extra := dial()
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("connection over the limit should be closed by the server, got %v", err)
	}
	// free one slot; a new connection must be served (stays open, no EOF within a moment)
	open[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := dial()
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		if isTimeout(err) {
			c.Close()
			return // accepted and idle: good
		}
		c.Close()
		if time.Now().After(deadline) {
			t.Fatal("a slot was freed but new connections are still refused")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
