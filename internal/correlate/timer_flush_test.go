package correlate

import (
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestAggregatorTimerFlushAndConfig(t *testing.T) {
	var mu sync.Mutex
	var got []rules.Alert
	agg := NewAggregator(AggregatorConfig{GroupWait: 30 * time.Millisecond, GroupInterval: 40 * time.Millisecond, PageSize: 10, MaxSamples: 3}, messages(func(al rules.Alert) {
		mu.Lock()
		got = append(got, al)
		mu.Unlock()
	}))
	defer agg.Close()

	cfg := agg.Config()
	if cfg.GroupWait != 30*time.Millisecond || cfg.GroupInterval != 40*time.Millisecond {
		t.Fatalf("Config() = %+v", cfg)
	}
	al := rules.Alert{Time: time.Now().UTC(), Rule: "Port down", Key: "sw1|Gi0/1", Host: "sw1", Level: "critical", Message: "down"}
	if !agg.Submit(al) {
		t.Fatal("first alert should be buffered while digest is enabled")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n == 0 {
		t.Fatal("digest timer did not flush the buffered alert")
	}

	agg.SetConfig(AggregatorConfig{GroupWait: 0, GroupInterval: 40 * time.Millisecond})
	if agg.Config().GroupWait > 0 {
		t.Fatalf("disabled digest still waits: %+v", agg.Config())
	}
	before := n
	if agg.Submit(rules.Alert{Time: time.Now().UTC(), Rule: "Port down", Key: "sw2|Gi0/2", Host: "sw2", Level: "critical", Message: "down"}) {
		t.Fatal("disabled digest should emit immediately")
	}
	mu.Lock()
	after := len(got)
	mu.Unlock()
	if after <= before {
		t.Fatal("immediate emit did not deliver the alert")
	}
}
