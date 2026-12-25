package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func openIncidentStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "logbell.db"), 7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func addIncidentAlert(t *testing.T, st *Store, at time.Time, rule, key, host string) {
	t.Helper()
	al := rules.Alert{Time: at, Rule: rule, Key: key, Host: host, Level: "critical", Message: rule}
	st.PrepareAlert(&al)
	st.AddAlert(al)
}

func TestResolveIncidentByID(t *testing.T) {
	st := openIncidentStore(t)
	t0 := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	addIncidentAlert(t, st, t0, "Port down", "sw1|Gi0/1", "sw1")
	active := st.ListIncidents("active", 10)
	if len(active) != 1 {
		t.Fatalf("want 1 active incident, got %+v", active)
	}
	id := active[0].ID

	if _, err := st.AckIncidentByID(id, "ops", "looking", t0.Add(30*time.Minute), t0.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	resolved, err := st.ResolveIncidentByID(id, "ops", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.State != IncidentResolved || resolved.ResolvedAt.IsZero() {
		t.Fatalf("resolve did not mark the incident resolved: %+v", resolved)
	}
	again, err := st.ResolveIncidentByID(id, "ops", t0.Add(2*time.Minute))
	if err != nil || again.State != IncidentResolved {
		t.Fatalf("resolving an already resolved incident should be idempotent: %+v err=%v", again, err)
	}
	if _, err := st.ResolveIncidentByID(id+1000, "ops", t0); err == nil {
		t.Fatal("resolving a missing incident should fail")
	}
	if _, err := st.AckIncidentByID(id, "ops", "", time.Time{}, t0, false); err == nil {
		t.Fatal("acknowledging a resolved incident should fail")
	}
	if got := st.ListIncidents("resolved", 10); len(got) != 1 || got[0].ID != id {
		t.Fatalf("resolved list = %+v", got)
	}
	if got := st.ListIncidents("active", 10); len(got) != 0 {
		t.Fatalf("resolved incident still active: %+v", got)
	}
}

func TestIncidentStatsCountsStates(t *testing.T) {
	st := openIncidentStore(t)
	now := time.Now().UTC()
	addIncidentAlert(t, st, now.Add(-3*time.Minute), "Port down", "sw1|Gi0/1", "sw1")
	addIncidentAlert(t, st, now.Add(-2*time.Minute), "Port down", "sw2|Gi0/2", "sw2")
	addIncidentAlert(t, st, now.Add(-time.Minute), "BGP neighbor down", "sw3|bgp", "sw3")
	list := st.ListIncidents("firing", 10)
	if len(list) != 3 {
		t.Fatalf("want 3 firing incidents, got %d", len(list))
	}
	if _, err := st.AckIncidentByID(list[0].ID, "ops", "ack", now.Add(time.Hour), now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ResolveIncidentByID(list[1].ID, "ops", now); err != nil {
		t.Fatal(err)
	}
	stats := st.IncidentStats(time.Time{})
	if stats.Firing != 1 || stats.Acked != 1 || stats.Resolved24h != 1 {
		t.Fatalf("stats = %+v, want firing=1 acked=1 resolved_24h=1", stats)
	}
	if st.DB() == nil {
		t.Fatal("DB() returned nil")
	}
}

func TestStoreCountersAndRuleFilterEdges(t *testing.T) {
	st := openIncidentStore(t)
	if st.WriteErrors() != 0 {
		t.Fatalf("fresh store write errors = %d", st.WriteErrors())
	}
	now := time.Now()
	st.Add(syslog.Message{Received: now, Time: now, Source: "10.0.0.1", Host: "sw1", Severity: 4, Raw: "link down", Message: "link down", Matches: []syslog.RuleMatch{{Index: 1, Rule: "Port down"}}})
	_ = st.Pending()
	st.Flush()
	if st.Pending() != 0 {
		t.Fatalf("pending after flush = %d", st.Pending())
	}
	if st.Written() < 1 {
		t.Fatalf("written = %d", st.Written())
	}
	rows, err := st.QueryLogs(t.Context(), LogQuery{Rule: "Port down", MaxSev: -1})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rule filter rows=%d err=%v", len(rows), err)
	}
	rows, err = st.QueryLogs(t.Context(), LogQuery{Rule: "Port", MaxSev: -1})
	if err != nil || len(rows) != 0 {
		t.Fatalf("substring rule filter rows=%d err=%v", len(rows), err)
	}
}

func TestListIncidentsDefaultLimitAndMissingAck(t *testing.T) {
	st := openIncidentStore(t)
	now := time.Now().UTC()
	addIncidentAlert(t, st, now, "Port down", "sw9|Gi0/9", "sw9")
	if got := st.ListIncidents("", 0); len(got) != 1 {
		t.Fatalf("default limit list = %+v", got)
	}
	if got := st.ListIncidents("acked", -5); len(got) != 0 {
		t.Fatalf("acked list = %+v", got)
	}
	if _, err := st.AckIncidentByID(99999, "ops", "", time.Time{}, now, false); err == nil {
		t.Fatal("acknowledging a missing incident should fail")
	}
	if _, err := st.GetIncident(99999); err == nil {
		t.Fatal("missing incident lookup should fail")
	}
}
