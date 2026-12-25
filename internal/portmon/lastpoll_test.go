package portmon

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Enabled devices with monitored ports showed "never polled" after any
// save: Save zeroed lastPoll to force a poll on the next tick, wiping the
// display value. last_poll must reflect the last selected-port poll and
// survive saves; a separate due flag drives the prompt re-poll.
func TestLastPollSurvivesSaveAndUpdatesOnSelectedPortPoll(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	m.timeout = 20 * time.Millisecond
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "127.0.0.1:9", Community: "public",
		Enabled: true, IntervalSec: 3600, Confirm: 99,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true}, {Index: 2, Name: "GE2", Enabled: false}}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	m.tick(context.Background(), t0)
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].LastPoll == nil || !snap[0].LastPoll.Equal(t0) {
		t.Fatalf("selected-port poll must set last_poll: %+v", snap)
	}
	// Saving the same config must not erase last_poll, and must mark the
	// device due so it re-polls promptly instead of waiting the interval.
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	snap = m.Snapshot()
	if snap[0].LastPoll == nil || !snap[0].LastPoll.Equal(t0) {
		t.Fatalf("save erased last_poll (shows never polled): %+v", snap[0].LastPoll)
	}
	t1 := t0.Add(time.Second)
	m.tick(context.Background(), t1)
	snap = m.Snapshot()
	if snap[0].LastPoll == nil || !snap[0].LastPoll.Equal(t1) {
		t.Fatalf("due device did not re-poll selected ports: last_poll=%v want %v", snap[0].LastPoll, t1)
	}
}

// Saving while the monitor runs polls the selected ports right away, so a
// just-added enabled device gets a real last_poll without waiting a tick.
func TestSavePollsImmediatelyWhenRunning(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "127.0.0.1:9", Community: "public",
		Enabled: true, IntervalSec: 3600, Confirm: 99,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true}}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if snap := m.Snapshot(); len(snap) == 1 && snap[0].LastPoll != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("last_poll never updated after save on a running monitor")
}
