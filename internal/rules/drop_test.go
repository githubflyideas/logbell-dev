package rules

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestDropRuleMode(t *testing.T) {
	rs := []Rule{
		{Enabled: true, Mode: "drop", Name: "Drop NTP heartbeat", Match: `(?i)ntp_sync`},
		{Enabled: true, Name: "Device restart", Events: []string{"reboot"}},
	}
	eng := NewEngine()
	if err := eng.Load(rs); err != nil {
		t.Fatalf("Load: %v", err)
	}
	now := time.Now()
	noise := syslog.Parse("<190>Dec 10 10:00:00 10.1.2.3 %SYS-6-NTP_SYNC: periodic sync", "all", now)
	if noise.Source != "10.1.2.3" {
		t.Fatalf("expected IP source 10.1.2.3, got %q", noise.Source)
	}
	if !eng.ShouldDrop(noise) {
		t.Fatalf("expected noise to be dropped")
	}
	if alerts := eng.Process(noise); len(alerts) != 0 {
		t.Fatalf("drop rule must not emit alerts, got %+v", alerts)
	}
	real := syslog.Parse("<189>Dec 10 10:00:01 sw1 %SYS-5-RELOAD: Reload requested", "10.1.2.4", now)
	if eng.ShouldDrop(real) {
		t.Fatalf("unrelated message must not be dropped")
	}
	if alerts := eng.Process(real); len(alerts) != 1 {
		t.Fatalf("expected 1 alert for real reboot, got %d", len(alerts))
	}
}

func TestDropRuleSummaryWarningsAndBacktest(t *testing.T) {
	drop := Rule{Enabled: true, Mode: "drop", Name: "Drop debug", Match: `debug_keepalive`, Count: 3, Window: Duration(5 * time.Minute), Cooldown: Duration(10 * time.Minute)}
	if got := Summary(drop); got != "text matches regex debug_keepalive; Drop mode: matching logs are discarded and are not archived, stored or alerted" {
		t.Fatalf("unexpected drop Summary: %q", got)
	}
	rs := []Rule{
		drop,
		{Enabled: true, Name: "normal debug", Match: `debug_keepalive`, Severity: "warning", Count: 1, Window: Duration(5 * time.Minute), Cooldown: Duration(10 * time.Minute)},
	}
	ws := Warnings(rs)
	if len(ws) == 0 {
		t.Fatalf("expected warnings for drop rule with Count>1 and shadowing normal rule")
	}

	eng := NewEngine()
	if err := eng.Load(rs); err != nil {
		t.Fatalf("Load: %v", err)
	}
	now := time.Now()
	if alerts := eng.CheckAbsent(now.Add(2 * time.Hour)); len(alerts) != 0 {
		t.Fatalf("expected 0 absent alerts, got %d", len(alerts))
	}

	bt, err := NewBacktester(rs)
	if err != nil {
		t.Fatalf("NewBacktester: %v", err)
	}
	bt.Feed(syslog.Parse("<190>Dec 10 10:00:00 10.1.2.3 debug_keepalive", "10.1.2.3", now))
	res := bt.Results()
	if len(res) < 2 || res[0].Matched != 1 || res[0].Alerts != 0 || res[1].Matched != 0 {
		t.Fatalf("unexpected drop backtest results: %+v", res)
	}
}
