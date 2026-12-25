package syslog

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBudgetTakeGive(t *testing.T) {
	b := NewBudget(100)
	if !b.Take(60, false) || !b.Take(40, false) {
		t.Fatal("takes within the limit must pass")
	}
	if b.Take(1, false) {
		t.Fatal("a take beyond the limit must be refused when not waiting")
	}
	b.Give(40)
	if b.Used() != 60 || !b.Take(40, false) {
		t.Fatalf("given-back bytes are usable again, used=%d", b.Used())
	}
	b.Give(100)
	if !b.Take(500, false) {
		t.Fatal("an empty budget lets one oversized item through, otherwise it could never pass")
	}
	if b.Take(1, false) {
		t.Fatal("…but nothing else while it is queued")
	}
}

func TestBudgetWaitUnblocksOnGive(t *testing.T) {
	b := NewBudget(10)
	b.Take(10, false)
	got := make(chan bool)
	go func() { got <- b.Take(5, true) }()
	select {
	case <-got:
		t.Fatal("a waiting take must wait while the budget is full")
	case <-time.After(50 * time.Millisecond):
	}
	b.Give(10)
	select {
	case ok := <-got:
		if !ok || b.Used() != 5 {
			t.Fatalf("ok=%v used=%d", ok, b.Used())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Give must wake the waiting take")
	}
}

func TestMessageSizeGrowsWithContent(t *testing.T) {
	short := Parse("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", "10.0.0.1", time.Now())
	long := Parse("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down "+strings.Repeat("x", 8000), "10.0.0.1", time.Now())
	if short.Size() < int64(len(short.Raw)) || long.Size()-short.Size() < 16000 {
		t.Fatalf("size must count raw and message text: short %d long %d", short.Size(), long.Size())
	}
	kv := Parse("<14>Dec  4 10:00:00 fw a=1 b=2 c=3 d=4", "10.0.0.1", time.Now())
	if kv.Size() <= int64(320+len(kv.Raw)+len(kv.Message)) {
		t.Fatalf("fields are counted too: %d", kv.Size())
	}
}

// With all workers stuck (rules or disk cannot keep up), long UDP lines are dropped at the byte cap: drops start long before 65536 entries, and queued bytes stay under the cap.
func TestPipelineBoundsQueuedBytes(t *testing.T) {
	release := make(chan struct{})
	var handled sync.WaitGroup
	var stuck atomic.Int32
	p := NewPipeline(func(Message) { stuck.Add(1); <-release; handled.Done() })
	const limit = 1 << 20 // small cap so the race detector does not parse 32 MB of long lines
	p.bytes = NewBudget(limit)
	line := []byte("<14>Dec  4 10:00:00 host app: " + strings.Repeat("y", 8<<10))
	drop0 := Stats.Dropped.Load()
	accepted := 0
	for i := 0; i < 1000; i++ {
		if p.Line(line, fmt.Sprintf("10.0.%d.1", i), "udp", time.Now(), false) { // many sources, so that every worker gets some
			accepted++
		}
	}
	dropped := int(Stats.Dropped.Load() - drop0)
	if dropped == 0 || accepted+dropped != 1000 {
		t.Fatalf("8 KB lines must hit the byte limit: accepted %d dropped %d", accepted, dropped)
	}
	// queued plus those held by stuck workers (one each)
	if max := limit/(len(line)+96) + runtime.NumCPU() + 1; accepted > max {
		t.Fatalf("accepted %d lines, more than the byte limit allows (%d)", accepted, max)
	}
	if p.bytes.Used() > limit {
		t.Fatalf("queued %d bytes, limit %d", p.bytes.Used(), limit)
	}

	// A worker returns a line's bytes when it takes the line, before its handler blocks. Wait until every
	// worker is stuck in the handler, or one that starts late would free room and the TCP line below would not wait.
	for deadline := time.Now().Add(5 * time.Second); int(stuck.Load()) < runtime.NumCPU() && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if int(stuck.Load()) < runtime.NumCPU() {
		t.Fatalf("only %d of %d workers picked up a line", stuck.Load(), runtime.NumCPU())
	}
	// Workers that started late freed room when they took their line. Fill it again, so the queue is full for good.
	for i := 0; i < 1000 && p.Line(line, "10.0.0.1", "udp", time.Now(), false); i++ {
		accepted++
	}
	// TCP (block) never drops: it waits for room
	tcpDone := make(chan bool)
	go func() { tcpDone <- p.Line(line, "10.0.0.2", "tcp", time.Now(), true) }()
	select {
	case <-tcpDone:
		t.Fatal("a reliable input must wait (back-pressure), not overflow the byte limit")
	case <-time.After(50 * time.Millisecond):
	}
	handled.Add(accepted + 1)
	close(release)
	if ok := <-tcpDone; !ok {
		t.Fatal("the waiting TCP line must be accepted once there is room")
	}
	handled.Wait()
	p.Close()
	if p.bytes.Used() != 0 {
		t.Fatalf("all bytes given back after the queue drains, used=%d", p.bytes.Used())
	}
}
