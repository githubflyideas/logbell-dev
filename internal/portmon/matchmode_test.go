package portmon

import (
	"strings"
	"testing"
	"time"
)

// evalOnce runs one direction against a flat baseline. Confirm is 1, so
// a hit returns the alert immediately.
func evalOnce(t *testing.T, devMode, portMode string, rule PortRule, base, cur float64) string {
	t.Helper()
	rule.MatchMode = portMode
	d := DeviceConfig{Name: "sw", Addr: "10.0.0.1", IntervalSec: 60, Confirm: 1, DefaultMatchMode: devMode}
	st := &dirState{samples: []float64{base, base, base}}
	a := evalDirection(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1"}, "inbound", st, cur, time.Now())
	if a == nil {
		return ""
	}
	return a.Message
}

func TestMatchModeTruthTable(t *testing.T) {
	both := PortRule{Index: 1, Enabled: true, MinMbps: 1, UpPct: 50, DownPct: 50, AbsUp: 10, AbsDown: 10}
	cases := []struct {
		name               string
		devMode, portMode  string
		rule               PortRule
		base, cur          float64
		wantAlert, wantHit string
	}{
		// Spike: base 100, cur 160 hits ratio (+60%) and absolute (+60).
		{"any both hit", "", "any", both, 100, 160, "surge", "ratio +50%, absolute +10.0 Mbps"},
		{"all both hit", "", "all", both, 100, 160, "surge", "ratio +50%, absolute +10.0 Mbps"},
		// Spike: cur 120 hits absolute only (+20 Mbps, +20%).
		{"any absolute only", "", "any", both, 100, 120, "surge", "absolute +10.0 Mbps"},
		{"all absolute only", "", "all", both, 100, 120, "", ""},
		// Spike: base 10, cur 16 hits ratio only (+60%, +6 Mbps).
		{"any ratio only", "", "any", both, 10, 16, "surge", "ratio +50%"},
		{"all ratio only", "", "all", both, 10, 16, "", ""},
		// Inheritance and explicit override in both directions.
		{"inherit device all", "all", "", both, 100, 120, "", ""},
		{"inherit device any", "any", "", both, 100, 120, "surge", "absolute"},
		{"inherit empty device", "", "", both, 100, 120, "surge", "absolute"},
		{"port any overrides device all", "all", "any", both, 100, 120, "surge", "absolute"},
		{"port all overrides device any", "any", "all", both, 100, 120, "", ""},
		// Drop mirrors spike: cur 40 hits both, cur 80 absolute only,
		// base 10 cur 4 ratio only.
		{"all drop both hit", "", "all", both, 100, 40, "drop", "ratio -50%, absolute -10.0 Mbps"},
		{"any drop absolute only", "", "any", both, 100, 80, "drop", "absolute -10.0 Mbps"},
		{"all drop absolute only", "", "all", both, 100, 80, "", ""},
		{"all drop ratio only", "", "all", both, 10, 4, "", ""},
		// With only one threshold enabled, "all" degenerates to it.
		{"all ratio only enabled", "", "all", PortRule{Index: 1, Enabled: true, MinMbps: 1, UpPct: 50}, 100, 160, "surge", "ratio"},
		{"all absolute only enabled", "", "all", PortRule{Index: 1, Enabled: true, MinMbps: 1, AbsUp: 10}, 100, 120, "surge", "absolute"},
		{"all none enabled", "", "all", PortRule{Index: 1, Enabled: true, MinMbps: 1}, 100, 500, "", ""},
		{"any none enabled", "", "any", PortRule{Index: 1, Enabled: true, MinMbps: 1}, 100, 500, "", ""},
		// Below the floor nothing fires in either mode.
		{"all below floor", "", "all", PortRule{Index: 1, Enabled: true, MinMbps: 1000, UpPct: 50, AbsUp: 10}, 100, 160, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg := evalOnce(t, c.devMode, c.portMode, c.rule, c.base, c.cur)
			if c.wantAlert == "" {
				if msg != "" {
					t.Fatalf("want no alert, got %q", msg)
				}
				return
			}
			if !strings.Contains(msg, c.wantAlert) || !strings.Contains(msg, "matched: "+c.wantHit) {
				t.Fatalf("want %s matched %q, got %q", c.wantAlert, c.wantHit, msg)
			}
		})
	}
}

func TestMatchModeNormalizeAndValidate(t *testing.T) {
	d := DeviceConfig{Addr: "10.0.0.1", DefaultMatchMode: " ALL ",
		Ports: []PortRule{{Index: 1, MatchMode: " Any "}, {Index: 2}}}
	normalizeDevice(&d)
	if d.DefaultMatchMode != "all" || d.Ports[0].MatchMode != "any" || d.Ports[1].MatchMode != "" {
		t.Fatalf("normalize = %q/%q/%q, want all/any/empty (explicit any must survive)",
			d.DefaultMatchMode, d.Ports[0].MatchMode, d.Ports[1].MatchMode)
	}
	if err := validateDevices([]DeviceConfig{d}); err != nil {
		t.Fatalf("valid modes rejected: %v", err)
	}
	for _, bad := range []DeviceConfig{
		{Addr: "10.0.0.1", DefaultMatchMode: "both"},
		{Addr: "10.0.0.1", Ports: []PortRule{{Index: 1, MatchMode: "either"}}},
	} {
		if err := validateDevices([]DeviceConfig{bad}); err == nil {
			t.Fatalf("invalid mode accepted: %+v", bad)
		}
	}
}
