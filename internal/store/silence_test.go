package store

import (
	"fmt"
	"testing"
	"time"
)

func seedSource(t *testing.T, s *Store, host, src string, n int, start time.Time, step time.Duration) {
	t.Helper()
	for i := 0; i < n; i++ {
		s.Add(logAt(host, src, fmt.Sprintf("heartbeat %d", i), 6, start.Add(time.Duration(i)*step)))
	}
	s.Flush()
}

// Source silence is off by default: a frequent source going quiet produces
// nothing until an operator picks a threshold for it. There is no automatic
// rhythm and no built-in 30-minute floor.
func TestSilenceOffByDefault(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// 139 entries in 24 hours, then silent for 40 minutes: the old automatic
	// mode alerted here; now nothing is monitored by default.
	seedSource(t, s, "sw1", "10.0.0.1", 139, now.Add(-24*time.Hour), 10*time.Minute)
	if alerts := s.SilenceCheck(now); len(alerts) != 0 {
		t.Fatalf("default must not monitor any source: %+v", alerts)
	}
	srcs := s.Sources(now)
	if len(srcs) != 1 || srcs[0].EffectiveMin != 0 || srcs[0].Silent {
		t.Errorf("default source state must be off: %+v", srcs)
	}
	// an explicit 0 (the old automatic value) and -1 both mean off too
	for _, off := range []int{0, -1} {
		if err := s.SetSourceThreshold("10.0.0.1", off); err != nil {
			t.Fatal(err)
		}
		if alerts := s.SilenceCheck(now); len(alerts) != 0 {
			t.Fatalf("threshold %d must stay off: %+v", off, alerts)
		}
	}
}

// Opting in with a fixed threshold records one ordinary info note (never a
// warning, never pushed), once, and one info note on recovery.
func TestSilenceOptInInfoOnlyAndRecovers(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	seedSource(t, s, "sw1", "10.0.0.1", 30, now.Add(-98*time.Minute), 2*time.Minute)
	if err := s.SetSourceThreshold("10.0.0.1", 30); err != nil {
		t.Fatal(err)
	}
	alerts := s.SilenceCheck(now)
	if len(alerts) != 1 || alerts[0].Rule != "Source silent" || alerts[0].Recovered {
		t.Fatalf("silence note expected: %+v", alerts)
	}
	if a := alerts[0]; a.Level != "info" || a.Severity != "info" || !a.NoNotify {
		t.Fatalf("silence must be an ordinary info record that is never pushed: %+v", a)
	}
	if alerts := s.SilenceCheck(now.Add(time.Minute)); len(alerts) != 0 {
		t.Fatalf("silence must be noted once: %+v", alerts)
	}
	srcs := s.Sources(now)
	if len(srcs) != 1 || !srcs[0].Silent || srcs[0].EffectiveMin != 30 {
		t.Errorf("opted-in source state: %+v", srcs)
	}
	s.Add(logAt("sw1", "10.0.0.1", "back again", 6, now.Add(2*time.Minute)))
	s.Flush()
	alerts = s.SilenceCheck(now.Add(3 * time.Minute))
	if len(alerts) != 1 || !alerts[0].Recovered || alerts[0].Severity != "info" || !alerts[0].NoNotify {
		t.Fatalf("recovery info note expected: %+v", alerts)
	}
	if alerts := s.SilenceCheck(now.Add(4 * time.Minute)); len(alerts) != 0 {
		t.Fatalf("recovery must be noted once: %+v", alerts)
	}
}

// A marker left by the old default-on mode (threshold 0, already alerted)
// is cleared silently after upgrade: no recovery note, no silent flag.
func TestSilenceLegacyMarkerClearedSilently(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	seedSource(t, s, "sw1", "10.0.0.1", 30, now.Add(-98*time.Minute), 2*time.Minute)
	if _, err := s.db.Exec(`INSERT INTO source_state(source,threshold_min,alerted_at) VALUES('10.0.0.1',0,?)`,
		now.Add(-10*time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if srcs := s.Sources(now); len(srcs) != 1 || srcs[0].Silent {
		t.Errorf("legacy marker must not show silent while off: %+v", srcs)
	}
	s.Add(logAt("sw1", "10.0.0.1", "back again", 6, now.Add(time.Minute)))
	s.Flush()
	if alerts := s.SilenceCheck(now.Add(2 * time.Minute)); len(alerts) != 0 {
		t.Fatalf("legacy recovery must stay silent: %+v", alerts)
	}
	var alerted int64
	if err := s.db.QueryRow(`SELECT alerted_at FROM source_state WHERE source='10.0.0.1'`).Scan(&alerted); err != nil || alerted != 0 {
		t.Errorf("legacy marker must be cleared: alerted=%d err=%v", alerted, err)
	}
}

func TestEffectiveThreshold(t *testing.T) {
	for _, c := range []struct{ in, want int }{{-1, 0}, {0, 0}, {1, 1}, {45, 45}, {10080, 10080}} {
		if got := effectiveThreshold(c.in); got != c.want {
			t.Errorf("effectiveThreshold(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestSilenceMultipleSourcesOnlyOptedIn(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// both silent for 40 minutes; only sw1 was opted in
	seedSource(t, s, "sw1", "10.0.0.1", 30, now.Add(-98*time.Minute), 2*time.Minute)
	seedSource(t, s, "sw2", "10.0.0.2", 30, now.Add(-98*time.Minute), 2*time.Minute)
	if err := s.SetSourceThreshold("10.0.0.1", 30); err != nil {
		t.Fatal(err)
	}
	alerts := s.SilenceCheck(now)
	if len(alerts) != 1 || alerts[0].Addr != "10.0.0.1" {
		t.Fatalf("only the opted-in source should be noted: %+v", alerts)
	}
	srcs := s.Sources(now)
	if len(srcs) != 2 {
		t.Fatalf("sources: %+v", srcs)
	}
	bySrc := map[string]SourceInfo{}
	for _, x := range srcs {
		bySrc[x.Source] = x
	}
	if !bySrc["10.0.0.1"].Silent || bySrc["10.0.0.2"].Silent {
		t.Errorf("silent flags: %+v", bySrc)
	}
	if bySrc["10.0.0.1"].Count24h != 30 || bySrc["10.0.0.2"].EffectiveMin != 0 {
		t.Errorf("counts/threshold: %+v", bySrc)
	}
}

func TestSilenceThresholdValidation(t *testing.T) {
	s := open(t, 0)
	for _, bad := range []int{-100, -2, 10081, 999999} {
		if err := s.SetSourceThreshold("10.0.0.1", bad); err == nil {
			t.Errorf("threshold %d must be rejected", bad)
		}
	}
	for _, good := range []int{-1, 0, 1, 30, 10080} {
		if err := s.SetSourceThreshold("10.0.0.1", good); err != nil {
			t.Errorf("threshold %d must be accepted: %v", good, err)
		}
	}
	if err := s.SetSourceThreshold("", 10); err == nil {
		t.Error("empty source must be rejected")
	}
}
