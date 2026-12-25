package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

// After a restart, the incidents of the SNMP monitor are its own again, and those about ports nobody watches any more are closed.
func TestResumePortMon(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pm := portmon.New(filepath.Join(t.TempDir(), "portmon.json"))
	dev := portmon.DeviceConfig{ID: "a", Name: "core", Addr: "127.0.0.1", Community: "public", Enabled: true, Ports: []portmon.PortRule{{Index: 1, Name: "Gi1", Enabled: true}}}
	if err := pm.Save([]portmon.DeviceConfig{dev}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []portmon.Ref{{Rule: portmon.RuleLink, Key: "core/Gi1/link"}, {Rule: portmon.RuleLink, Key: "core/Gi2/link"}, {Rule: portmon.RuleUnreachable, Key: "old/snmp"}} {
		a := rules.Alert{Time: time.Now(), Rule: ref.Rule, Key: ref.Key, Source: "traffic", Severity: "warning"}
		st.PrepareAlert(&a)
	}
	open := func() (keys string) {
		for _, in := range st.ListIncidents("active", 10) {
			keys += in.Key + " "
		}
		return keys
	}
	resumePortMon(pm, st)
	if got := open(); got != "core/Gi1/link " {
		t.Fatalf("%q", got)
	}
	dev.Ports[0].Paused = true
	if err := pm.Save([]portmon.DeviceConfig{dev}); err != nil {
		t.Fatal(err)
	}
	if got := open(); got != "" {
		t.Fatalf("the paused port's incident stays open: %q", got)
	}
}
