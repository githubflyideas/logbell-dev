package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/portmon"
)

// An unreadable probe config (here: sealed with a secret.key that is not
// this instance's) is kept beside the data, never overwritten by the next
// save, and the probe starts empty instead of blocking startup.
func TestUnreadablePortMonConfigIsKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "portmon.json")
	if err := portmon.New(path).Save([]portmon.DeviceConfig{{ID: "a", Name: "sw", Addr: "10.0.0.1", Community: "s3cret", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "secret.key")); err != nil { // a restore that forgot the key
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	pm := openPortMon(dir, now)
	if n := len(pm.Snapshot()); n != 0 {
		t.Fatalf("%d devices loaded from an unreadable config, want none", n)
	}
	if err := pm.Save([]portmon.DeviceConfig{{ID: "b", Name: "new", Addr: "10.0.0.2", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(path + ".unreadable-20261223-100000")
	if err != nil || string(kept) != string(orig) {
		t.Fatalf("original config not preserved intact: err=%v\n%s", err, kept)
	}

	// A readable config loads as usual and nothing is moved.
	pm = openPortMon(dir, now.Add(time.Hour))
	if n := len(pm.Snapshot()); n != 1 {
		t.Fatalf("%d devices after a clean start, want 1", n)
	}
	if _, err := os.Stat(path + ".unreadable-20261223-110000"); !os.IsNotExist(err) {
		t.Fatalf("a readable config was moved aside: %v", err)
	}
}
