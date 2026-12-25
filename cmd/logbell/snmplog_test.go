package main

import (
	"context"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestSNMPAlertsStandAmongTheLogsOfTheirDevice(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	live, stop := st.Subscribe()
	defer stop()
	now := time.Now().Truncate(time.Millisecond)
	out := snmpAlert(st, func() []notify.Target { return nil }, nil)
	down := rules.Alert{Time: now, Rule: portmon.RuleLink, Key: "sw1 Gi0/1", Host: "sw1", Addr: "10.0.0.1", Source: "traffic",
		Level: "warning", Severity: "warning", Text: "sw1 Gi0/1 is down", Details: []string{"Uplink", "10G"}}
	up := down
	up.Time, up.Recovered, up.Level, up.Severity, up.Text = now.Add(time.Second), true, "info", "info", "sw1 Gi0/1 has recovered"
	out(down)
	out(up)

	if got := st.Alerts(); len(got) != 2 {
		t.Fatalf("the alerts themselves: %+v", got)
	}
	for _, want := range []string{"LINK_DOWN", "LINK_UP"} {
		select {
		case m := <-live:
			if m.Mnemonic != want || m.Module != "SNMP" || m.Host != "sw1" || m.Source != "10.0.0.1" {
				t.Fatalf("live stream: %+v", m)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not in the live stream: " + want)
		}
	}
	st.Flush()
	got, err := st.QueryLogs(context.Background(), store.LogQuery{Host: "10.0.0.1", MaxSev: -1, Limit: 10})
	if err != nil || len(got) != 2 {
		t.Fatalf("history of the device: %+v, %v", got, err)
	}
	back, first := got[0], got[1]
	if first.Level != "warning" || first.Raw != "sw1 Gi0/1 is down\nUplink\n10G" || !first.Received.Equal(now) || first.Light != "" {
		t.Errorf("the alert: %+v", first)
	}
	if back.Level != "info" || back.Light != "recovery" {
		t.Errorf("the recovery is the lightest kind of entry: %+v", back)
	}
	if len(first.Matches) != 1 || first.Matches[0].Rule != portmon.RuleLink || first.Matches[0].PushStatus != "no_channel" {
		t.Errorf("which rule, and what became of the notification: %+v", first.Matches)
	}
}

func TestSNMPLogLevelsAndNames(t *testing.T) {
	for _, c := range []struct {
		a        rules.Alert
		mnemonic string
		level    string
		severity int
	}{
		{rules.Alert{Rule: portmon.RuleSurge, Level: "warning"}, "TRAFFIC_SURGE", "warning", 4},
		{rules.Alert{Rule: portmon.RuleSurge, Level: "info", Recovered: true}, "TRAFFIC_RECOVERED", "info", 6},
		{rules.Alert{Rule: portmon.RuleDrop, Severity: "critical"}, "TRAFFIC_DROP", "crit", 2},
		{rules.Alert{Rule: portmon.RuleUnreachable, Level: "error"}, "UNREACHABLE", "error", 3},
		{rules.Alert{Rule: portmon.RuleUnreachable, Recovered: true}, "REACHABLE", "info", 6},
		{rules.Alert{Rule: "something new"}, "PORT_ALERT", "info", 6},
	} {
		m := snmpAlertToLog(c.a, "", "")
		if m.Mnemonic != c.mnemonic || m.Level != c.level || m.Severity != c.severity || m.Received.IsZero() {
			t.Errorf("%+v: %s %s %d", c.a, m.Mnemonic, m.Level, m.Severity)
		}
	}
	if m := snmpAlertToLog(rules.Alert{Addr: "10.0.0.9"}, "", ""); m.Host != "10.0.0.9" || m.Source != "10.0.0.9" || m.Input != syslog.InputSNMP {
		t.Errorf("a device without a name: %+v", m)
	}
}
