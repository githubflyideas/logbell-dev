package rules

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// Per-mode regression: drop neither stores nor alerts, shadow records without notifying, disabled does not evaluate, normal alerts as usual.
type modeCase struct {
	mode   string
	match  string
	drop   bool
	alerts int
}

var modeCases = []modeCase{
	{
		mode:   "drop",
		match:  "ntp_sync",
		drop:   true,
		alerts: 0,
	},
	{
		mode:   "drop",
		match:  "keepalive",
		drop:   true,
		alerts: 0,
	},
	{
		mode:   "shadow",
		match:  "error_burst",
		drop:   false,
		alerts: 1,
	},
	{
		mode:   "",
		match:  "error_burst",
		drop:   false,
		alerts: 1,
	},
	{
		mode:   "off",
		match:  "error_burst",
		drop:   false,
		alerts: 0,
	},
}

func TestRuleModeCases(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, c := range modeCases {
		t.Run(c.mode+"/"+c.match, func(t *testing.T) {
			r := Rule{Enabled: c.mode != "off", Mode: c.mode, Name: "Mode cases", Match: c.match, Severity: "warning", Count: 1, Window: Duration(5 * time.Minute)}
			if c.mode == "off" {
				r.Mode = ""
			}
			eng := NewEngine()
			if err := eng.Load([]Rule{r}); err != nil {
				t.Fatal(err)
			}
			m := syslog.Parse("<187>Dec 10 10:00:00 sw1 "+c.match+" happened", "10.0.0.1", now)
			m.Received = now
			if got := eng.ShouldDrop(m); got != c.drop {
				t.Errorf("ShouldDrop=%v, want %v", got, c.drop)
			}
			if got := len(eng.Process(m)); got != c.alerts {
				t.Errorf("got %d alerts, want %d", got, c.alerts)
			}
		})
	}
}

// Per-case counting-window regression: fire only when the count is reached inside the window; old hits outside it do not accumulate.
type countCase struct {
	count int
	sends int
	want  int
}

var countCases = []countCase{
	{
		count: 1,
		sends: 1,
		want:  1,
	},
	{
		count: 2,
		sends: 1,
		want:  0,
	},
	{
		count: 2,
		sends: 2,
		want:  1,
	},
	{
		count: 3,
		sends: 2,
		want:  0,
	},
	{
		count: 3,
		sends: 3,
		want:  1,
	},
	{
		count: 5,
		sends: 4,
		want:  0,
	},
	{
		count: 5,
		sends: 5,
		want:  1,
	},
	{
		count: 10,
		sends: 9,
		want:  0,
	},
	{
		count: 10,
		sends: 10,
		want:  1,
	},
}

func TestRuleCountCases(t *testing.T) {
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, c := range countCases {
		r := Rule{Enabled: true, Name: "Count cases", Match: "flap_event", Severity: "warning", Count: c.count, Window: Duration(10 * time.Minute), GroupBy: "host"}
		eng := NewEngine()
		if err := eng.Load([]Rule{r}); err != nil {
			t.Fatal(err)
		}
		got := 0
		for i := 0; i < c.sends; i++ {
			at := base.Add(time.Duration(i) * time.Minute)
			m := syslog.Parse("<188>Dec 10 10:00:00 sw1 flap_event", "10.0.0.1", at)
			m.Received = at
			got += len(eng.Process(m))
		}
		if got != c.want {
			t.Errorf("count=%d sends=%d: got %d alerts, want %d", c.count, c.sends, got, c.want)
		}
	}
}

// Per-case rule-summary regression: mode and thresholds must appear in the plain-language summary, so the UI matches the actual logic.
func TestRuleSummaryModeCases(t *testing.T) {
	cases := []struct {
		rule Rule
		want string
	}{
		{
			rule: Rule{Enabled: true, Mode: "drop", Name: "Drop", Match: "noise"},
			want: "Drop mode",
		},
		{
			rule: Rule{Enabled: true, Mode: "shadow", Name: "Shadow", Match: "noise", Severity: "warning", Count: 1, Window: Duration(5 * time.Minute)},
			want: "Shadow",
		},
		{
			rule: Rule{Enabled: true, Name: "Count", Match: "flap", Severity: "critical", Count: 4, Window: Duration(10 * time.Minute), GroupBy: "host"},
			want: "at least 4 times within 10 minutes",
		},
	}
	for _, c := range cases {
		got := Summary(c.rule)
		found := false
		for i := 0; i+len(c.want) <= len(got); i++ {
			if got[i:i+len(c.want)] == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s summary %q missing %q", c.rule.Name, got, c.want)
		}
	}
}
