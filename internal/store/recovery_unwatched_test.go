package store

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestEndUnwatched(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	for _, key := range []string{"sw1/Gi1/link", "sw1/Gi2/link"} {
		a := rules.Alert{Time: rec0, Rule: "Port link down", Key: key, Source: "traffic", Severity: "warning"}
		st.PrepareAlert(&a)
		st.AddAlert(a)
	}
	if n := len(st.OpenOf("Port link down")); n != 2 {
		t.Fatalf("%d open", n)
	}
	st.EndUnwatched("Port link down", "sw1/Gi1/link", rec0.Add(time.Hour))
	st.EndUnwatched("Port link down", "sw9/Gi1/link", rec0.Add(time.Hour))
	open := st.OpenOf("Port link down")
	if len(open) != 1 || open[0].Key != "sw1/Gi2/link" {
		t.Fatalf("%+v", open)
	}
	if in := st.ListIncidents("resolved", 10); len(in) != 1 || in[0].ResolvedBy != ResolvedByUnwatched {
		t.Fatalf("%+v", in)
	}
	for _, a := range st.Alerts() {
		if a.RecoveredAt != nil {
			t.Fatalf("nobody knows whether it is over: %+v", a)
		}
	}
	if s := st.IncidentStats(rec0.Add(2 * time.Hour)); s.AvgMTTRSec != 0 {
		t.Fatalf("%+v", s)
	}
}
