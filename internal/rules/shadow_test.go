package rules

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestShadowModeAlertsMarked(t *testing.T) {
	eng := NewEngine()
	rs := []Rule{
		{Enabled: true, Mode: "shadow", Name: "Shadow", Events: []string{"port_down"}, Cooldown: Duration(time.Second)},
		{Enabled: true, Name: "Live", Events: []string{"bgp_down"}},
		{Enabled: false, Mode: "shadow", Name: "Disabled shadow", Events: []string{"port_down"}, Cooldown: Duration(time.Second)},
	}
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	alerts := eng.Process(syslog.Parse(
		"<187>Dec  1 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "10.0.0.1", now))
	if len(alerts) != 1 || alerts[0].Rule != "Shadow" || !alerts[0].Shadow {
		t.Fatalf("shadow alert expected, got %+v", alerts)
	}
	// Going live: removing mode makes the same rule produce non-shadow alerts.
	rs[0].Mode = ""
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	alerts = eng.Process(syslog.Parse(
		"<187>Dec  1 10:01:00 sw1 %LINK-3-UPDOWN: Interface Gi0/2, changed state to down", "10.0.0.1", now.Add(time.Minute)))
	if len(alerts) != 1 || alerts[0].Shadow {
		t.Fatalf("promoted rule must alert normally: %+v", alerts)
	}
}

func TestShadowModeValidationAndOldJSON(t *testing.T) {
	if err := Validate([]Rule{{Name: "x", Mode: "draft", Match: "down"}}); err == nil {
		t.Error("unknown mode must be rejected with guidance")
	}
	// Legacy config without a mode field = normally enabled; semantics unchanged.
	var rs []Rule
	if err := json.Unmarshal([]byte(`[{"enabled":true,"name":"old","events":["port_down"]}]`), &rs); err != nil {
		t.Fatal(err)
	}
	if err := Validate(rs); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine()
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	alerts := eng.Process(syslog.Parse(
		"<187>Dec  1 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "10.0.0.1", time.Now()))
	if len(alerts) != 1 || alerts[0].Shadow {
		t.Fatalf("old config must alert normally: %+v", alerts)
	}
	// mode survives a JSON round trip
	b, _ := json.Marshal(Rule{Enabled: true, Mode: "shadow", Name: "s", Match: "x"})
	var back Rule
	if err := json.Unmarshal(b, &back); err != nil || back.Mode != "shadow" {
		t.Errorf("mode round trip: %s %+v", b, back)
	}
}

// A shadow rule with the same conditions as a live rule is normal trial use; no duplicate warning.
func TestShadowTwinNoDuplicateWarning(t *testing.T) {
	rs := []Rule{
		{Enabled: true, Name: "Live", Events: []string{"port_down"}, Cooldown: Duration(time.Second)},
		{Enabled: true, Mode: "shadow", Name: "Shadow", Events: []string{"port_down"}, Cooldown: Duration(time.Second)},
	}
	_ = Validate(rs)
	warnNone(t, rs)
}
