package store

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestRuleHealthCountersPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rs := []rules.Rule{
		{Enabled: true, Name: "Port", Events: []string{"port_down"}},
		{Enabled: true, Mode: "shadow", Name: "Shadow", Events: []string{"bgp_down"}},
		{Enabled: true, Name: "Quiet", Events: []string{"reboot"}},
	}
	s.SyncRules(rs, now.Add(-2*time.Hour))
	for i := 0; i < 5; i++ {
		s.RecordMatch("Port", now.Add(-time.Duration(i)*time.Minute))
	}
	s.AddAlert(rules.Alert{Time: now, Rule: "Port", Severity: "warning"})
	s.RecordMatch("Shadow", now)
	s.AddAlert(rules.Alert{Time: now, Rule: "Shadow", Severity: "warning", Shadow: true})
	s.Flush()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// counts survive reopening
	s2, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	hs := s2.RuleHealthFor(rs, now)
	byName := map[string]RuleHealth{}
	for _, h := range hs {
		byName[h.Rule] = h
	}
	if h := byName["Port"]; h.Matches7d != 5 || h.Alerts7d != 1 || h.LastMatch == nil || h.LastFire == nil {
		t.Errorf("port health: %+v", h)
	}
	if h := byName["Shadow"]; h.Shadow7d != 1 || len(h.Flags) != 1 || h.Flags[0] != "shadow" {
		t.Errorf("shadow health: %+v", h)
	}
	if h := byName["Quiet"]; len(h.Flags) != 1 || h.Flags[0] != "never_matched" || h.EnabledSince == nil {
		t.Errorf("never matched flag: %+v", h)
	}
}

func TestRuleHealthFlags(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	rs := []rules.Rule{{Enabled: true, Name: "Noisy", Events: []string{"port_down"}}}
	s.SyncRules(rs, now.Add(-time.Hour))
	for i := 0; i < 100; i++ {
		s.AddAlert(rules.Alert{Time: now, Rule: "Noisy", Severity: "warning"})
	}
	h := s.RuleHealthFor(rs, now)[0]
	found := false
	for _, f := range h.Flags {
		found = found || f == "frequent"
	}
	if !found || h.Alerts7d != 100 {
		t.Errorf("frequent flag: %+v", h)
	}
	// recently enabled with no hit is not never_matched, to avoid noise
	rs2 := []rules.Rule{{Enabled: true, Name: "New", Events: []string{"reboot"}}}
	s.SyncRules(rs2, now)
	if h := s.RuleHealthFor(rs2, now)[0]; len(h.Flags) != 0 {
		t.Errorf("fresh rule must not be flagged: %+v", h)
	}
	// disabling clears enabled_since; re-enabling restarts the clock
	rs2[0].Enabled = false
	s.SyncRules(rs2, now)
	rs2[0].Enabled = true
	s.SyncRules(rs2, now.Add(time.Hour))
	h = s.RuleHealthFor(rs2, now.Add(time.Hour))[0]
	if h.EnabledSince == nil || !h.EnabledSince.Equal(now.Add(time.Hour).Truncate(time.Millisecond)) {
		t.Errorf("enabled_since must restart: %+v", h.EnabledSince)
	}
}

func TestRuleHealthDailyPruningAndRemoval(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	rs := []rules.Rule{{Enabled: true, Name: "old", Events: []string{"port_down"}}}
	s.SyncRules(rs, now.Add(-48*time.Hour))
	// a hit 20 days ago must not count toward 7 days, and is cleaned on flush
	s.RecordMatch("old", now.AddDate(0, 0, -20))
	s.RecordMatch("old", now)
	s.Flush()
	h := s.RuleHealthFor(rs, now)[0]
	if h.Matches7d != 1 {
		t.Errorf("matches_7d must exclude old days: %+v", h)
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM rule_daily WHERE rule='old'`).Scan(&rows)
	if rows != 1 {
		t.Errorf("daily rows must be pruned to recent days, got %d", rows)
	}
	// deleting a rule clears enabled_since
	s.SyncRules(nil, now)
	h = s.RuleHealthFor(rs, now)[0]
	if h.EnabledSince != nil {
		t.Errorf("removed rule must clear enabled_since: %+v", h)
	}
	for _, f := range h.Flags {
		if f == "never_matched" {
			t.Errorf("matched rule must not be flagged never_matched: %+v", h)
		}
	}
}

func TestRuleHealthShadowNotCountedAsAlert(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	rs := []rules.Rule{
		{Enabled: true, Mode: "shadow", Name: "Shadow", Events: []string{"bgp_down"}},
		{Enabled: false, Name: "Off", Events: []string{"reboot"}},
	}
	s.SyncRules(rs, now.Add(-2*time.Hour))
	for i := 0; i < 3; i++ {
		s.RecordMatch("Shadow", now)
		s.AddAlert(rules.Alert{Time: now, Rule: "Shadow", Severity: "warning", Shadow: true})
	}
	hs := s.RuleHealthFor(rs, now)
	if hs[0].Alerts7d != 0 || hs[0].Shadow7d != 3 || hs[0].Matches7d != 3 {
		t.Errorf("shadow counters: %+v", hs[0])
	}
	if hs[1].EnabledSince != nil || len(hs[1].Flags) != 0 {
		t.Errorf("disabled rule must have no flags: %+v", hs[1])
	}
}
