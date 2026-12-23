package main

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

type chain struct {
	st     *store.Store
	smart  *correlate.Correlator
	mu     sync.Mutex
	alerts []rules.Alert
	h      func(syslog.Message)
}

func newChain(t *testing.T) *chain {
	t.Helper()
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng := rules.NewEngine()
	if err := eng.Load(settings.DefaultRules()); err != nil {
		t.Fatal(err)
	}
	c := &chain{st: st}
	c.smart = correlate.New(func(a rules.Alert) { c.mu.Lock(); c.alerts = append(c.alerts, a); c.mu.Unlock() })
	c.h = newHandler(st, nil, eng, c.smart)
	return c
}

func TestUnknownPortLeavesMessageUntouched(t *testing.T) {
	c := newChain(t)
	now := time.Now()
	c.h(syslog.Parse("<187>Dec  4 10:00:00 sw9 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "10.9.9.9", now))
	rows := c.st.Recent("", 7, "sw9", 5)
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	if _, ok := rows[0].Fields["port_desc"]; ok {
		t.Fatalf("invented a description: %v", rows[0].Fields)
	}
}

// The handler is called from many receiver goroutines at once; nothing may be lost or race.
func TestHandlerIsSafeUnderConcurrency(t *testing.T) {
	c := newChain(t)
	const workers, each = 8, 250
	var wg sync.WaitGroup
	now := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				c.h(syslog.Parse(fmt.Sprintf("<190>Dec  4 10:00:00 h%d msg %d", w, i), "10.0.0.1", now))
			}
		}(w)
	}
	wg.Wait()
	c.st.Flush()
	if got := c.st.Stats(now).Total; got+int(c.st.Dropped()) < workers*each {
		t.Fatalf("stored %d + dropped %d < %d sent", got, c.st.Dropped(), workers*each)
	}
}
