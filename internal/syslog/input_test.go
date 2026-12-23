package syslog

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu  sync.Mutex
	got []Message
}

func (s *sink) add(m Message) { s.mu.Lock(); s.got = append(s.got, m); s.mu.Unlock() }
func (s *sink) wait(t *testing.T, n int) []Message {
	t.Helper()
	for i := 0; i < 200; i++ {
		s.mu.Lock()
		if len(s.got) >= n {
			out := append([]Message(nil), s.got...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Fatalf("received only %d, want %d: %+v", len(s.got), n, s.got)
	return nil
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestPipelineUnrecognizedAndClose(t *testing.T) {
	s := &sink{}
	p := NewPipeline(s.add)
	before := Stats.Unrecognized.Load()
	p.Line([]byte("just some text"), "10.0.0.9", "udp", time.Now(), false)
	p.Line([]byte("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"), "10.0.0.1", "tcp", time.Now(), true)
	got := s.wait(t, 2)
	p.Close()
	p.Close() // repeated close is harmless
	if p.Line([]byte("x"), "1", "udp", time.Now(), true) {
		t.Fatal("must not receive after close")
	}
	if Stats.Unrecognized.Load()-before != 1 {
		t.Fatal("unrecognized count must be 1")
	}
	u := p.Unknown.List()
	if len(u) != 1 || u[0].Source != "10.0.0.9" || u[0].Count != 1 || u[0].Sample[0] != "just some text" || u[0].Input != "udp" {
		t.Fatalf("unknown = %+v", u)
	}
	for _, m := range got {
		if m.Input == "" {
			t.Fatal("Input not set")
		}
	}
	p.Unknown.Reset()
	if len(p.Unknown.List()) != 0 {
		t.Fatal("reset")
	}
}

func TestUnrecognizedBounds(t *testing.T) {
	u := NewUnrecognized()
	now := time.Now()
	for i := 0; i < unknownSources+10; i++ {
		u.Add(Message{Source: fmt.Sprint(i), Received: now.Add(time.Duration(i) * time.Second), Raw: "x"})
	}
	for i := 0; i < 10; i++ {
		u.Add(Message{Source: "big", Host: "h", Received: now.Add(time.Hour), Raw: strings.Repeat("y", unknownLineMax+10)})
	}
	l := u.List()
	if len(l) != unknownSources {
		t.Fatalf("source count %d", len(l))
	}
	if l[0].Source != "big" || l[0].Count != 10 || len(l[0].Sample) != unknownSamples || len(l[0].Sample[0]) != unknownLineMax || l[0].Host != "h" {
		t.Fatalf("top = %+v", l[0].Source)
	}
	for _, x := range l {
		if x.Source == "0" {
			t.Fatal("oldest source must be evicted")
		}
	}
}

func TestServeSyslog(t *testing.T) {
	addr := freeAddr(t)
	s := &sink{}
	p := NewPipeline(s.add)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); Serve(ctx, addr, p) }()
	time.Sleep(100 * time.Millisecond)
	u, _ := net.Dial("udp", addr)
	u.Write([]byte("<190>Dec  4 10:00:00 sw1 udp line one\n<190>Dec  4 10:00:00 sw1 udp line two"))
	c, _ := net.Dial("tcp", addr)
	c.Write([]byte("<190>Dec  4 10:00:00 sw1 tcp line\n"))
	c.Close()
	got := s.wait(t, 3)
	if !Stats.Up.Load() {
		t.Fatal("Up")
	}
	cancel()
	wg.Wait()
	p.Close()
	in := map[string]int{}
	for _, m := range got {
		in[m.Input]++
	}
	if in["udp"] != 2 || in["tcp"] != 1 {
		t.Fatalf("%v", in)
	}
	if Serve(ctx, "bad addr", p) == nil {
		t.Fatal("invalid address must error")
	}
}
