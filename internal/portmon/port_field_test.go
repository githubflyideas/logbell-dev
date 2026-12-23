package portmon

import (
	"os"
	"path/filepath"
	"testing"
)

// The add form is one row: IP, community, port (161 shown by default),
// Advanced. The port is its own field; older configs that embedded it
// in the address keep working and split on load/save.
func TestPortFieldDefaultsAndLegacyAddr(t *testing.T) {
	if ep, err := Endpoint("10.0.0.1", 0); err != nil || ep != "10.0.0.1:161" {
		t.Errorf("default endpoint = %q, %v", ep, err)
	}
	if ep, err := Endpoint("10.0.0.1", 1161); err != nil || ep != "10.0.0.1:1161" {
		t.Errorf("custom endpoint = %q, %v", ep, err)
	}
	if _, err := Endpoint("10.0.0.1", 70000); err == nil {
		t.Error("out-of-range port accepted")
	}
	// Explicit port wins over one embedded by an older config.
	if ep, err := Endpoint("10.0.0.1:1161", 2161); err != nil || ep != "10.0.0.1:2161" {
		t.Errorf("explicit-over-embedded = %q, %v", ep, err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "portmon.json")
	legacy := `[{"id":"a","name":"core","addr":"10.0.0.1:1161","community":"public","enabled":true,"interval_sec":60,"confirm":2,"ports":[]},` +
		`{"id":"b","name":"acc","addr":"10.0.0.2","community":"public","enabled":true,"interval_sec":60,"confirm":2,"ports":[]}]`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m := New(path)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	if snap[0].Addr != "10.0.0.1" || snap[0].Port != 1161 {
		t.Errorf("legacy embedded port not split: %+v", snap[0].DeviceConfig)
	}
	if snap[1].Addr != "10.0.0.2" || snap[1].Port != 161 {
		t.Errorf("missing port must default to 161: %+v", snap[1].DeviceConfig)
	}
	// Same IP on a different UDP port is a different device, not a dup.
	devs := []DeviceConfig{
		{ID: "a", Addr: "10.0.0.1", Port: 161, Community: "public", Enabled: true},
		{ID: "b", Addr: "10.0.0.1", Port: 1161, Community: "public", Enabled: true},
	}
	if err := m.Save(devs); err != nil {
		t.Fatalf("same IP different port rejected: %v", err)
	}
	devs[1].Port = 161
	if err := m.Save(devs); err == nil {
		t.Error("same IP same port duplicate accepted")
	}
}
