package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestIncidentStateMachineFullLifecycle(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "logbell.db"), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)

	a1 := rules.Alert{
		Time: t0, Rule: "Port down", Key: "sw-core-01|GE1/0/1",
		Host: "sw-core-01", Level: "critical", Message: "GE1/0/1 link down",
	}
	if !st.PrepareAlert(&a1) {
		t.Fatal("expected initial alert to notify")
	}
	st.AddAlert(a1)

	active := st.ListIncidents("active", 50)
	if len(active) != 1 || active[0].State != IncidentFiring || active[0].Version != 1 {
		t.Fatalf("expected 1 firing incident v1, got %+v", active)
	}
	incID := active[0].ID

	a2 := rules.Alert{
		Time: t0.Add(2 * time.Minute), Rule: "Port down", Key: "sw-core-01|GE1/0/1",
		Host: "sw-core-01", Level: "critical", Message: "GE1/0/1 still down",
	}
	st.PrepareAlert(&a2)
	st.AddAlert(a2)

	in, err := st.GetIncident(incID)
	if err != nil || in.OccurrenceCount != 2 || in.Version != 2 {
		t.Fatalf("expected occurrence=2 v2, got %+v err=%v", in, err)
	}

	acked, err := st.AckIncidentByID(incID, "alice", "checking fiber", t0.Add(40*time.Minute), t0.Add(10*time.Minute), false)
	if err != nil || acked.State != IncidentAcked || acked.MTTASec != 600 {
		t.Fatalf("unexpected acked incident: %+v err=%v", acked, err)
	}

	a3 := rules.Alert{
		Time: t0.Add(15 * time.Minute), Rule: "Port down", Key: "sw-core-01|GE1/0/1",
		Host: "sw-core-01", Level: "critical", Message: "GE1/0/1 flap",
	}
	if st.PrepareAlert(&a3) {
		t.Fatal("expected alert inside timed silence to be suppressed")
	}
	in, _ = st.GetIncident(incID)
	if in.State != IncidentAcked || in.SuppressedCount != 1 {
		t.Fatalf("expected acked with suppressed=1, got %+v", in)
	}

	aRec := rules.Alert{
		Time: t0.Add(25 * time.Minute), Rule: "Port down", Key: "sw-core-01|GE1/0/1",
		Host: "sw-core-01", Level: "info", Message: "GE1/0/1 link up", Recovered: true,
	}
	st.PrepareAlert(&aRec)
	in, _ = st.GetIncident(incID)
	if in.State != IncidentResolved || in.MTTRSec != 1500 {
		t.Fatalf("expected resolved with mttr=1500s, got %+v", in)
	}
	for _, al := range st.Alerts() {
		if al.Rule == "Port down" && !al.Recovered && al.AckedBy == "" {
			t.Fatalf("older alert resurrected as unacknowledged: %+v", al)
		}
	}

	aNew := rules.Alert{
		Time: t0.Add(2 * time.Hour), Rule: "Port down", Key: "sw-core-01|GE1/0/1",
		Host: "sw-core-01", Level: "critical", Message: "GE1/0/1 down again",
	}
	if !st.PrepareAlert(&aNew) {
		t.Fatal("expected new firing after resolution to notify")
	}
	active = st.ListIncidents("active", 50)
	if len(active) != 1 || active[0].ID == incID || active[0].State != IncidentFiring {
		t.Fatalf("expected new firing incident ID != %d, got %+v", incID, active)
	}

	stats := st.IncidentStats(t0.Add(2*time.Hour + time.Minute))
	if stats.Firing != 1 || stats.Resolved24h != 1 || stats.AvgMTTASec != 600 || stats.AvgMTTRSec != 1500 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestIncidentRetentionPurge(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "logbell.db"), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldTime := now.AddDate(0, 0, -10)
	recentTime := now.AddDate(0, 0, -2)

	// Old resolved incident -> must be purged.
	st.PrepareAlert(&rules.Alert{Time: oldTime, Rule: "Old", Key: "sw1", Host: "sw1", Message: "down"})
	st.PrepareAlert(&rules.Alert{Time: oldTime.Add(time.Minute), Rule: "Old", Key: "sw1", Host: "sw1", Recovered: true})

	// Recent resolved incident -> must be kept.
	st.PrepareAlert(&rules.Alert{Time: recentTime, Rule: "Recent", Key: "sw2", Host: "sw2", Message: "down"})
	st.PrepareAlert(&rules.Alert{Time: recentTime.Add(time.Minute), Rule: "Recent", Key: "sw2", Host: "sw2", Recovered: true})

	// Old still-firing incident -> active incidents must NEVER be purged.
	st.PrepareAlert(&rules.Alert{Time: oldTime, Rule: "StillFiring", Key: "sw3", Host: "sw3", Message: "down"})

	st.purge(now)

	all := st.ListIncidents("", 50)
	if len(all) != 2 {
		t.Fatalf("expected 2 incidents after retention purge (Recent + StillFiring), got %d: %+v", len(all), all)
	}
	for _, in := range all {
		if in.Rule == "Old" {
			t.Fatalf("expired resolved incident was not purged: %+v", in)
		}
	}
}

func TestIncidentConcurrentPrepareAndAckRace(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "logbell.db"), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	base := time.Now().UTC()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				al := rules.Alert{
					Time:    base.Add(time.Duration(worker*100+i) * time.Millisecond),
					Rule:    "BGP down",
					Key:     fmt.Sprintf("rtr-%d|10.0.0.1", worker%2),
					Host:    fmt.Sprintf("rtr-%d", worker%2),
					Level:   "critical",
					Message: "BGP peer down",
				}
				st.PrepareAlert(&al)
				if i%5 == 0 {
					_, _ = st.AckAlertAt(al.Rule, al.Key, "ops", "ack", time.Time{}, time.Now().UTC(), false, time.Time{})
				}
			}
		}(g)
	}
	wg.Wait()

	active := st.ListIncidents("active", 50)
	if len(active) > 2 {
		t.Fatalf("partial unique index invariant violated: expected <=2 active incidents, got %d", len(active))
	}
}
