package main

import (
	"cmp"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// snmpAlert returns the outlet for alerts of the SNMP port monitor. Each one is also recorded as a
// log, so that it stands among the logs of its device in the live stream and in the history. It does
// not go through the log rules again, and it is not archived: hosts/ holds what devices sent.
func snmpAlert(st *store.Store, targets func() []notify.Target, agg *correlate.Aggregator) func(rules.Alert) {
	return func(a rules.Alert) {
		status, detail := emitAlert(st, targets(), agg, a)
		st.Add(snmpAlertToLog(a, status, detail))
	}
}

// snmpAlertToLog turns an alert of the port monitor into a log of the device.
func snmpAlertToLog(a rules.Alert, status, detail string) syslog.Message {
	at := a.Time
	if at.IsZero() {
		at = time.Now()
	}
	text := cmp.Or(a.Text, a.Message)
	m := syslog.Message{Received: at, Time: at, Host: cmp.Or(a.Host, a.Addr), Source: cmp.Or(a.Addr, a.Host), Input: syslog.InputSNMP,
		Severity: 6, Level: "info", Module: "SNMP", Mnemonic: snmpMnemonic(a), Message: text, Raw: strings.Join(append([]string{text}, a.Details...), "\n"), Known: true,
		Matches: []syslog.RuleMatch{{Rule: a.Rule, Severity: a.Severity, PushStatus: status, PushDetail: detail}}}
	if a.Recovered {
		m.Light = "recovery"
		return m
	}
	switch strings.ToLower(cmp.Or(a.Level, a.Severity)) {
	case "crit", "critical":
		m.Severity, m.Level = 2, "crit"
	case "error":
		m.Severity, m.Level = 3, "error"
	case "warning":
		m.Severity, m.Level = 4, "warning"
	}
	return m
}

func snmpMnemonic(a rules.Alert) string {
	switch {
	case a.Rule == portmon.RuleLink && a.Recovered:
		return "LINK_UP"
	case a.Rule == portmon.RuleLink:
		return "LINK_DOWN"
	case a.Rule == portmon.RuleUnreachable && a.Recovered:
		return "REACHABLE"
	case a.Rule == portmon.RuleUnreachable:
		return "UNREACHABLE"
	case a.Recovered:
		return "TRAFFIC_RECOVERED"
	case a.Rule == portmon.RuleSurge:
		return "TRAFFIC_SURGE"
	case a.Rule == portmon.RuleDrop:
		return "TRAFFIC_DROP"
	}
	return "PORT_ALERT"
}
