package portmon

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Reproduce the reported sequence: first discovery works, the device is
// deleted, and re-adding the same address times out. The agent only answers
// its real community; anything else is dropped silently, which is exactly
// the bare i/o timeout the operator saw.
func TestDeleteAndReaddSameAddr(t *testing.T) {
	a := newBigAgent(8)
	a.want = "s3cret"
	ctx := context.Background()

	ports, err := discoverWithConn(ctx, a, a.target, "10.0.0.1:161", "s3cret", 200*time.Millisecond)
	if err != nil || len(ports) != 8 {
		t.Fatalf("first discover: ports=%d err=%v", len(ports), err)
	}

	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	dev := DeviceConfig{ID: "sw1", Name: "10.0.0.1", Addr: "10.0.0.1", Community: "s3cret", Enabled: true}
	if err := m.Save([]DeviceConfig{dev}); err != nil {
		t.Fatal(err)
	}
	// While the device is still saved, a masked/blank community typed into
	// the add form for the same address must resolve to the saved value,
	// not silently fall back to public.
	if got := m.ResolveCommunity("", "10.0.0.1", secretMask); got != "s3cret" {
		t.Fatalf("masked re-add for saved addr resolved to %q, want saved community", got)
	}
	if got := m.ResolveCommunity("", "10.0.0.1:161", ""); got != "s3cret" {
		t.Fatalf("blank re-add for saved addr resolved to %q, want saved community", got)
	}

	// Delete the device, then re-add: the saved community is gone, so the
	// form must still carry what the operator typed (the frontend used to
	// clear it while keeping name/address, sending public instead).
	if err := m.Save(nil); err != nil {
		t.Fatal(err)
	}
	if got := m.ResolveCommunity("", "10.0.0.1", secretMask); got != "public" {
		t.Fatalf("after delete, masked community resolved to %q, want public fallback", got)
	}
	// What the old form sent after delete: public. The agent drops it and
	// the error must say community is a suspect, not a bare i/o timeout.
	_, err = discoverWithConn(ctx, a, a.target, "10.0.0.1:161", "public", 200*time.Millisecond)
	if err == nil {
		t.Fatal("discover with wrong community must fail")
	}
	if !strings.Contains(err.Error(), "community") {
		t.Fatalf("timeout error must hint at community, got: %v", err)
	}
	// With the retained community the re-add works again.
	ports, err = discoverWithConn(ctx, a, a.target, "10.0.0.1:161", "s3cret", 200*time.Millisecond)
	if err != nil || len(ports) != 8 {
		t.Fatalf("re-add discover: ports=%d err=%v", len(ports), err)
	}
}

// Deleting a device must cancel its in-flight poll: a stale poller keeps
// hammering the switch while the operator re-adds it, and a large chassis
// agent under that load drops the discovery requests.
func TestSaveDeleteCancelsInflightPoll(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	dev := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "s3cret", Enabled: true}
	if err := m.Save([]DeviceConfig{dev}); err != nil {
		t.Fatal(err)
	}
	cancelled := false
	m.mu.Lock()
	m.rt["sw1"] = &deviceRuntime{ports: map[int]*portRuntime{}, cancel: func() { cancelled = true }}
	m.mu.Unlock()
	if err := m.Save(nil); err != nil {
		t.Fatal(err)
	}
	if !cancelled {
		t.Fatal("deleting a device did not cancel its in-flight poll")
	}
}
