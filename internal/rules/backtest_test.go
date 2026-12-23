package rules

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func btMsg(at time.Time, host, text string) syslog.Message {
	return syslog.Parse("<187>Dec  1 10:00:00 "+host+" "+text, "10.0.0.1", at)
}

func TestBacktestCountsAndCooldown(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	// Alert only after 3 hits within 5 minutes, with a 10-minute cooldown: the first 3 fire once,
	// 3 more during cooldown do not fire, and 3 more after cooldown fire again.
	rs := []Rule{{Name: "Port", Events: []string{"port_down"}, Count: 3,
		Window: Duration(5 * time.Minute), Cooldown: Duration(10 * time.Minute)}}
	bt, err := NewBacktester(rs)
	if err != nil {
		t.Fatal(err)
	}
	down := "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down"
	for _, off := range []time.Duration{
		0, time.Minute, 2 * time.Minute, // Trigger
		3 * time.Minute, 4 * time.Minute, 5 * time.Minute, // within cooldown
		13 * time.Minute, 14 * time.Minute, 15 * time.Minute, // fires again
	} {
		bt.Feed(btMsg(base.Add(off), "sw1", down))
	}
	bt.Feed(btMsg(base.Add(16*time.Minute), "sw1", "everything is fine"))
	res := bt.Results()
	if len(res) != 1 {
		t.Fatalf("results: %+v", res)
	}
	r := res[0]
	if r.Matched != 9 || r.Alerts != 2 {
		t.Errorf("matched=%d alerts=%d, want 9/2", r.Matched, r.Alerts)
	}
	if r.FirstFire == nil || !r.FirstFire.Equal(base.Add(2*time.Minute)) {
		t.Errorf("first fire: %v", r.FirstFire)
	}
	if r.LastFire == nil || !r.LastFire.Equal(base.Add(15*time.Minute)) {
		t.Errorf("last fire: %v", r.LastFire)
	}
	if len(r.Samples) != 3 {
		t.Errorf("samples capped at 3, got %d", len(r.Samples))
	}
}

func TestBacktestDraftRuleForcedEnabled(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	rs := []Rule{{Name: "draft", Enabled: false, Match: "down"}}
	bt, err := NewBacktester(rs)
	if err != nil {
		t.Fatal(err)
	}
	bt.Feed(btMsg(base, "sw1", "link down"))
	if r := bt.Results()[0]; r.Matched != 1 || r.Alerts != 1 {
		t.Errorf("draft rule must backtest as enabled: %+v", r)
	}
	if rs[0].Enabled {
		t.Error("backtester must not mutate caller's rules")
	}
}

func TestBacktestRatio(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	rs := []Rule{{Name: "error ratio", Events: []string{"error_or_above"}, RatioPct: 50, RatioMin: 4,
		Window: Duration(5 * time.Minute), Cooldown: Duration(time.Hour)}}
	bt, err := NewBacktester(rs)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		bt.Feed(syslog.Parse("<131>Dec  1 10:00:00 sw1 something failed", "10.0.0.1", base.Add(time.Duration(i)*time.Minute)))
	}
	bt.Feed(btMsg(base.Add(3*time.Minute), "sw1", "all good"))
	if r := bt.Results()[0]; r.Alerts != 1 {
		t.Errorf("3/4 errors = 75%% must fire once: %+v", r)
	}
}

func TestBacktestInvalidRule(t *testing.T) {
	if _, err := NewBacktester([]Rule{{Name: "x", Match: "("}}); err == nil {
		t.Error("invalid regex must error")
	}
}

func TestBacktestGroupingAndMultipleRules(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	rs := []Rule{
		{Name: "by device", Events: []string{"port_down"}, Count: 2, Window: Duration(5 * time.Minute), Cooldown: Duration(time.Hour)},
		{Name: "total", Events: []string{"port_down"}, Count: 2, Window: Duration(5 * time.Minute), Cooldown: Duration(time.Hour), GroupBy: "none"},
		{Name: "no match", Events: []string{"bgp_down"}},
	}
	bt, err := NewBacktester(rs)
	if err != nil {
		t.Fatal(err)
	}
	down := "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down"
	bt.Feed(btMsg(base, "sw1", down))
	bt.Feed(btMsg(base.Add(time.Minute), "sw2", down))
	res := bt.Results()
	// One hit per device is below threshold; 2 hits in total fire.
	if res[0].Matched != 2 || res[0].Alerts != 0 {
		t.Errorf("per-host grouping: %+v", res[0])
	}
	if res[1].Matched != 2 || res[1].Alerts != 1 {
		t.Errorf("combined grouping: %+v", res[1])
	}
	if res[2].Matched != 0 || res[2].Alerts != 0 || res[2].FirstFire != nil {
		t.Errorf("no-hit rule: %+v", res[2])
	}
}

func TestBacktestSamplesCappedAndOrder(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	bt, err := NewBacktester([]Rule{{Name: "b", Match: "down"}, {Name: "a", Match: "down"}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		bt.Feed(btMsg(base.Add(time.Duration(i)*time.Hour), "sw1", "link down"))
	}
	res := bt.Results()
	if res[0].Name != "b" || res[1].Name != "a" {
		t.Errorf("results must keep input order: %+v", res)
	}
	if len(res[0].Samples) != 3 || res[0].Matched != 10 {
		t.Errorf("samples/matched: %+v", res[0])
	}
}
