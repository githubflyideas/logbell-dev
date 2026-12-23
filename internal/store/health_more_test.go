package store

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Match counts accumulate in memory first and flush only after 5 seconds; with nothing pending it does nothing.
func TestMaybeFlushHealthWaitsFiveSeconds(t *testing.T) {
	s, _ := openT(t)
	now := time.Now()
	s.maybeFlushHealth(now) // nothing pending: no error, no change
	s.RecordMatch("Port", now)
	s.healthMu.Lock()
	s.lastHealthFlush = now
	s.healthMu.Unlock()
	s.maybeFlushHealth(now.Add(2 * time.Second))
	s.healthMu.Lock()
	pending := len(s.pendingMatches)
	s.healthMu.Unlock()
	if pending != 1 {
		t.Fatalf("under 5 seconds must not flush: pending %d", pending)
	}
	s.maybeFlushHealth(now.Add(6 * time.Second))
	s.healthMu.Lock()
	pending = len(s.pendingMatches)
	s.healthMu.Unlock()
	if pending != 0 {
		t.Fatalf("over 5 seconds must flush: pending %d", pending)
	}
	hs := s.RuleHealthFor([]rules.Rule{{Name: "Port", Enabled: true}}, now)
	if hs[0].Matches7d != 1 || hs[0].LastMatch == nil {
		t.Fatalf("must be readable after flush: %+v", hs[0])
	}
}

// rule health markers: enabled over 1 hour never hit, >=100 alerts in 7 days.
func TestRuleHealthFlagsNeverMatchedAndFrequent(t *testing.T) {
	s, _ := openT(t)
	now := time.Now()
	rs := []rules.Rule{
		{Enabled: true, Name: "Never matched", Events: []string{"reboot"}},
		{Enabled: false, Name: "Disabled", Events: []string{"reboot"}},
		{Enabled: true, Name: "Too noisy", Events: []string{"port_down"}},
	}
	s.SyncRules(rs, now.Add(-3*time.Hour))
	for i := 0; i < 100; i++ {
		s.RecordMatch("Too noisy", now)
		s.AddAlert(rules.Alert{Time: now.Add(time.Duration(i) * time.Second), Rule: "Too noisy", Severity: "warning"})
	}
	got := map[string][]string{}
	for _, h := range s.RuleHealthFor(rs, now) {
		got[h.Rule] = h.Flags
	}
	if !reflect.DeepEqual(got["Never matched"], []string{"never_matched"}) {
		t.Errorf("never-hit: %v", got["Never matched"])
	}
	if len(got["Disabled"]) != 0 {
		t.Errorf("disabled rule must not be flagged: %v", got["Disabled"])
	}
	if !reflect.DeepEqual(got["Too noisy"], []string{"frequent"}) {
		t.Errorf("too-noisy: %v", got["Too noisy"])
	}
}

func TestDisplaySource(t *testing.T) {
	cases := []struct {
		in   SourceInfo
		want string
	}{
		{SourceInfo{Source: "10.0.0.1"}, "10.0.0.1"},
		{SourceInfo{Source: "10.0.0.1", Host: "10.0.0.1"}, "10.0.0.1"},
		{SourceInfo{Source: "10.0.0.1", Host: "core-sw1"}, "core-sw1 (10.0.0.1)"},
	}
	for _, c := range cases {
		if got := displaySource(c.in); got != c.want {
			t.Errorf("%+v => %q want %q", c.in, got, c.want)
		}
	}
}

// A match recorded before RuleHealthFor is always visible to it, even while the writer's timer flushes at the
// same moment (CI once saw a just-matched rule reported as never matched).
func TestRuleHealthSeesMatchesDuringConcurrentFlush(t *testing.T) {
	s, _ := openT(t)
	now := time.Now()
	rs := []rules.Rule{{Enabled: true, Name: "r"}}
	s.SyncRules(rs, now.Add(-3*time.Hour))
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // the writer's timer, as often as possible
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				s.maybeFlushHealth(time.Now().Add(time.Hour))
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("r%d", i)
		rs := []rules.Rule{{Enabled: true, Name: name}}
		s.SyncRules(rs, now.Add(-3*time.Hour))
		s.RecordMatch(name, now)
		if h := s.RuleHealthFor(rs, now); h[0].LastMatch == nil {
			t.Fatalf("round %d: a recorded match was not visible (flags %v)", i, h[0].Flags)
		}
	}
}
