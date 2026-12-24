package portmon

import (
	"strings"
	"testing"
	"time"
)

func TestEvalLinkDownAndRecovery(t *testing.T) {
	d := DeviceConfig{Name: "sw-core", Addr: "10.0.0.1", IntervalSec: 60, Confirm: 2}
	rule := PortRule{Index: 1, Name: "Gi1/0/1", Tag: "uplink", Enabled: true}
	pr := &portRuntime{}
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	if a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 2}, pr, now); a != nil {
		t.Fatalf("expected no alert on first down poll, got %+v", a)
	}
	if a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 0}, pr, now.Add(time.Minute)); a != nil {
		t.Fatalf("expected no alert on unknown status, got %+v", a)
	}
	if pr.downRun != 1 {
		t.Fatalf("unknown status changed downRun: got %d, want 1", pr.downRun)
	}
	a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 2}, pr, now.Add(2*time.Minute))
	if a == nil || a.Recovered || a.Rule != "Port link down" {
		t.Fatalf("expected link down alert, got %+v", a)
	}
	if !strings.Contains(a.Message, "sw-core") || !strings.Contains(a.Message, "Gi1/0/1") {
		t.Fatalf("link down message missing device/port: %q", a.Message)
	}
	if a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 2}, pr, now.Add(3*time.Minute)); a != nil {
		t.Fatalf("unexpected repeat alert while down: %+v", a)
	}
	if a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 0}, pr, now.Add(4*time.Minute)); a != nil {
		t.Fatalf("unexpected recovery on unknown status: %+v", a)
	}
	rec := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 1}, pr, now.Add(5*time.Minute))
	if rec == nil || !rec.Recovered || rec.Key != a.Key {
		t.Fatalf("expected paired recovery alert, got %+v (down key %q)", rec, a.Key)
	}
	if !strings.Contains(rec.Message, "sw-core") || !strings.Contains(rec.Message, "Gi1/0/1") {
		t.Fatalf("recovery message missing device/port: %q", rec.Message)
	}
	if a := evalLink(d, rule, PortInfo{Index: 1, Name: "Gi1/0/1", Alias: "to-router", OperStatus: 1}, pr, now.Add(6*time.Minute)); a != nil {
		t.Fatalf("unexpected extra alert while up: %+v", a)
	}
}
