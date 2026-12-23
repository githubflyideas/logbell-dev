package portmon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The operator added the same switch twice because the monitored-ports
// page had not refreshed yet: two entries, one with no saved ports and
// one with 44 saved but none monitored, and a year-1 "last poll" time.
// Saving a duplicate address must now be rejected, an old config that
// already contains duplicates must load merged (no saved port lost),
// and a never-polled device must not marshal a zero time.
func TestDuplicateAddressRejectedAndMergedOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portmon.json")
	m := New(path)
	dup := []DeviceConfig{
		{ID: "a", Name: "sw", Addr: "192.168.243.161", Community: "public", Enabled: true},
		{ID: "b", Name: "sw", Addr: "192.168.243.161:161", Community: "s3cret", Enabled: true,
			Ports: []PortRule{{Index: 1, Name: "Gi1", Enabled: false}, {Index: 2, Name: "Gi2", Enabled: true}}},
	}
	if err := m.Save(dup); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate address save: err=%v, want duplicate rejection", err)
	}
	// Hostname case and the default port are the same switch too.
	dup[0].Addr, dup[1].Addr = "Core-1", "core-1:161"
	if err := m.Save(dup); err == nil {
		t.Fatal("case/port-variant duplicate address must be rejected")
	}

	// A config written by the old build loads as one merged device.
	dup[0].Addr, dup[1].Addr = "192.168.243.161", "192.168.243.161:161"
	dup[0].Ports = []PortRule{{Index: 1, Name: "Gi1", Enabled: true}}
	b, err := json.Marshal(dup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := New(path)
	if err := m2.Load(); err != nil {
		t.Fatalf("load duplicate config: %v", err)
	}
	devs := m2.Snapshot()
	if len(devs) != 1 {
		t.Fatalf("merged devices=%d, want 1: %+v", len(devs), devs)
	}
	if len(devs[0].Ports) != 2 || !devs[0].Ports[0].Enabled || !devs[0].Ports[1].Enabled {
		t.Fatalf("merged ports lost or disabled: %+v", devs[0].Ports)
	}
	if devs[0].Community != secretMask || !devs[0].HasCommunity {
		t.Fatalf("merged community not masked/kept: %+v", devs[0])
	}
	// Never polled: no last_poll / updated_at keys at all, never year 1.
	out, err := json.Marshal(devs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "last_poll") || strings.Contains(string(out), "0001-") {
		t.Fatalf("zero time leaked into snapshot JSON: %s", out)
	}
}

// Double-clicking save fires concurrent PUTs; they share one tmp path,
// so Save must serialize instead of interleaving writes.
func TestConcurrentSaveSerialized(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	dev := []DeviceConfig{{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "public", Enabled: true,
		Ports: []PortRule{{Index: 1, Name: "Gi1", Enabled: true}}}}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- m.Save(dev)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent save: %v", err)
		}
	}
	if got := m.Snapshot(); len(got) != 1 {
		t.Fatalf("devices after concurrent saves=%d, want 1", len(got))
	}
}
