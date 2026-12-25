package settings

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestDefaultRules(t *testing.T) {
	rs := DefaultRules()
	if err := rules.Validate(rs); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent":                                             "BGP neighbor down",
		"<188>Dec  4 2026 10:00:00 HW %%01IFNET/4/LINK_STATE(l)[1]:The line protocol IP on the interface GE0/0/1 has entered the DOWN state.": "Port down",
		"<188>Dec  4 10:00:00 sw1 %ENVMON-4-FAN_FAIL: Fan 2 fault detected":                                                                   "Power / fan / temperature / UPS fault",
		"<189>Dec  4 10:00:00 sw1 %SYS-5-CONFIG_I: Configured from console by admin on vty0":                                                  "Configuration changed",
		"<186>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted":                                                                           "Device restart",
	}
	for line, want := range cases {
		hits, _ := rules.Test(rs, syslog.Parse(line, "10.0.0.1", time.Now()))
		found := false
		for _, h := range hits {
			found = found || h == want
		}
		if !found {
			t.Errorf("%q should match %q, got %v", line, want, hits)
		}
	}
}

// A lost routing neighbor is reported again when it is back. Ports are not: they come and go all day.
func TestDefaultRulesThatReportTheEnd(t *testing.T) {
	want := map[string]bool{"BGP neighbor down": true, "OSPF / IS-IS neighbor down": true}
	for _, r := range DefaultRules() {
		if r.NotifyUp != want[r.Name] {
			t.Errorf("%s: notify when it is over = %v", r.Name, r.NotifyUp)
		}
		delete(want, r.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing: %v", want)
	}
}
