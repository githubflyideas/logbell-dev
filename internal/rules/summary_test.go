package rules

import (
	"strings"
	"testing"
	"time"
)

func TestSummary(t *testing.T) {
	sev := 3
	cases := []struct {
		name string
		rule Rule
		want []string
	}{
		{"Single event once", Rule{Name: "x", Severity: "warning", Events: []string{"port_down"}, GroupFields: []string{"interface"}, Cooldown: Duration(10 * time.Minute)},
			[]string{"event \"Port down\"", "counted per device, further split by Port", "alert on the first occurrence", "silent for 10 minutes", "severity: Warning"}},
		{"Multi-event count", Rule{Name: "x", Events: []string{"port_down", "port_up"}, Count: 4, Window: Duration(10 * time.Minute), Cooldown: Duration(30 * time.Minute)},
			[]string{" or ", "at least 4 times within 10 minutes", "silent for 30 minutes"}},
		{"Regex excluding module", Rule{Name: "x", Match: "(?i)down", Exclude: "test", Module: "IFNET", Mnemonic: "LINK_STATE", MaxSeverity: &sev, Hosts: []string{"sw1", "10.0.0.1"}},
			[]string{"text matches regex (?i)down", "excluding logs that match test", "module is IFNET", "mnemonic is LINK_STATE", "severity ≤ 3", "only devices sw1, 10.0.0.1"}},
		{"field conditions", Rule{Name: "x", Conds: []Cond{{Field: "interface", Op: "contains", Value: "Gi"}, {Field: "state", Op: "eq", Value: "down"}}},
			[]string{"Port contains \"Gi\", and State equals \"down\""}},
		{"any field condition", Rule{Name: "x", Logic: "any", Conds: []Cond{{Field: "src_ip", Op: "exists"}, {Field: "user", Op: "nexists"}}},
			[]string{"Source IP has a value, or User name has no value"}},
		{"Ratio", Rule{Name: "x", RatioPct: 5, RatioMin: 20, Window: Duration(5 * time.Minute), RatioBase: []string{"http_any"}},
			[]string{"within 5 minutes, matches make up", "at least 5%", "at least 20 entries"}},
		{"Ratio event without denominator", Rule{Name: "x", RatioPct: 20, Window: Duration(time.Hour)},
			[]string{"alert when, within 1 hours, matches make up at least 20% of all logs of the group"}},
		{"Absence", Rule{Name: "x", Events: []string{"reboot"}, Absent: Duration(2 * time.Hour), Cooldown: Duration(time.Hour)},
			[]string{"after being seen, more than 2 hours without recurring raises one alert"}},
		{"Grouped by source shadow", Rule{Name: "x", GroupBy: "source", Mode: "shadow", Severity: "critical"},
			[]string{"counted per source address", "Shadow mode: record only, no notification", "severity: Critical"}},
		{"counted across all devices", Rule{Name: "x", GroupBy: "none"},
			[]string{"counted across all devices", "alert on the first occurrence"}},
	}
	for _, c := range cases {
		got := Summary(c.rule)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: Summary=%q missing %q", c.name, got, w)
			}
		}
		if c.name == "Absence" && strings.Contains(got, "silent") {
			t.Errorf("absent rule must not mention cooldown: %q", got)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	cases := map[Duration]string{
		0:                                   "0 seconds",
		Duration(30 * time.Second):          "30 seconds",
		Duration(5 * time.Minute):           "5 minutes",
		Duration(90 * time.Second):          "1 min 30 s",
		Duration(time.Hour):                 "1 hours",
		Duration(90 * time.Minute):          "1 h 30 min",
		Duration(26 * time.Hour):            "26 hours",
		Duration(45 * time.Second):          "45 seconds",
		Duration(2 * time.Hour):             "2 hours",
		Duration(15 * time.Minute):          "15 minutes",
		Duration(100 * time.Second):         "1 min 40 s",
		Duration(3*time.Hour + time.Minute): "3 h 1 min",
	}
	for in, want := range cases {
		if got := humanDuration(in).String(); got != want {
			t.Errorf("humanDuration(%v)=%q, want %q", time.Duration(in), got, want)
		}
	}
}

func TestSummaryUnknownEventAndField(t *testing.T) {
	got := Summary(Rule{Name: "x", Events: []string{"no_such_event"},
		Conds:       []Cond{{Field: "custom_field", Op: "contains", Value: "v"}},
		GroupFields: []string{"custom_field"}})
	for _, want := range []string{"event \"no_such_event\"", "custom_field contains \"v\"", "further split by custom_field"} {
		if !strings.Contains(got, want) {
			t.Errorf("Summary=%q missing %q", got, want)
		}
	}
}

func TestSummaryNoSeverityNoCooldown(t *testing.T) {
	got := Summary(Rule{Name: "x", Events: []string{"reboot"}})
	if strings.Contains(got, "severity: ") || strings.Contains(got, "silent") {
		t.Errorf("unset severity/cooldown must not be mentioned: %q", got)
	}
	if !strings.Contains(got, "alert on the first occurrence") {
		t.Errorf("Summary=%q should say it alerts on first occurrence", got)
	}
}

func TestSummarySeverityLevels(t *testing.T) {
	for sev, want := range map[string]string{
		"critical": "severity: Critical",
		"warning":  "severity: Warning",
		"info":     "severity: Info",
	} {
		got := Summary(Rule{Name: "x", Severity: sev, Events: []string{"reboot"}})
		if !strings.Contains(got, want) {
			t.Errorf("severity %s: Summary=%q missing %q", sev, got, want)
		}
	}
	// Do not invent a description for an unknown severity
	got := Summary(Rule{Name: "x", Severity: "bogus", Events: []string{"reboot"}})
	if strings.Contains(got, "severity: ") {
		t.Errorf("unknown severity must not get a severity description: %q", got)
	}
}

func TestSummaryTellsAboutTheRecoveryNotice(t *testing.T) {
	const notice = "also notifies when it is over"
	r := Rule{Name: "x", Events: []string{"port_down"}, NotifyUp: true}
	if got := Summary(r); !strings.Contains(got, notice) {
		t.Errorf("Summary=%q is missing %q", got, notice)
	}
	for _, mode := range []string{"shadow", "drop"} { // neither notifies about anything
		if r.Mode = mode; strings.Contains(Summary(r), notice) {
			t.Errorf("mode %s: %q", mode, Summary(r))
		}
	}
}

// What an operator typed is shown as it is, even when it looks like a place holder or a word of ours.
func TestSummaryLeavesValuesAlone(t *testing.T) {
	r := Rule{Name: "x", Exclude: "{1}{2}", Hosts: []string{"Port", "{1}"}, Conds: []Cond{{Field: "user", Op: "eq", Value: "{2} {1}"}}}
	if got, want := Summary(r), `excluding logs that match {1}{2}; only devices Port, {1}; field conditions: User name equals "{2} {1}"; `; !strings.HasPrefix(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, p := range Explain(r)[:2] {
		if _, ok := p.Args[0].(string); !ok {
			t.Errorf("%v: a typed value must be a string, not a phrase to translate", p)
		}
	}
}
