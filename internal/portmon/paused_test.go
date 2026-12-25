package portmon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// A paused port is not polled and cannot alert; when every monitored port
// of a device is paused the device sends no SNMP at all and reports no
// unreachable error, even though the address does not answer.
func TestPausedPortsAreNotPolledOrAlerted(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	m.timeout = 20 * time.Millisecond
	alerts := 0
	m.OnAlert = func(rules.Alert) { alerts++ }
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "127.0.0.1:9", Community: "public",
		Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{
			{Index: 1, Name: "GE1", Enabled: true, Paused: true},
			{Index: 2, Name: "GE2", Enabled: true, Paused: true},
		}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.tick(context.Background(), now)
	m.pollOne(context.Background(), d, now)
	snap := m.Snapshot()
	if alerts != 0 || snap[0].LastPoll != nil || snap[0].LastError != "" || len(snap[0].Live) != 0 {
		t.Fatalf("all-paused device was polled or alerted: alerts=%d snap=%+v", alerts, snap[0])
	}

	// Resuming one port polls again: the unreachable device errors and
	// alerts exactly as before pausing existed.
	d.Ports[1].Paused = false
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.tick(context.Background(), now.Add(2*time.Minute))
	snap = m.Snapshot()
	if alerts != 1 || snap[0].LastError == "" {
		t.Fatalf("resumed port did not poll/alert: alerts=%d snap=%+v", alerts, snap[0])
	}

	// Pausing everything again clears the stale error and stops alerts;
	// no recovery alert is invented for an operator pause either.
	d.Ports[1].Paused = true
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.tick(context.Background(), now.Add(4*time.Minute))
	snap = m.Snapshot()
	if alerts != 1 || snap[0].LastError != "" {
		t.Fatalf("pause-all kept error/alerts: alerts=%d snap=%+v", alerts, snap[0])
	}
}

// Pausing drops the port's runtime state, so the first sample after a
// resume only seeds the counter baseline: a link that is down and a huge
// counter jump from traffic during the pause must not false-alert, and a
// new traffic level becomes the baseline instead of a spike against the
// pre-pause one.
func TestResumeSeedsBaselineWithoutFalseAlert(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "public",
		Enabled: true, IntervalSec: 60, Confirm: 2,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true, MinMbps: 10, UpPct: 50, DownPct: 50}}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	m.mu.Lock()
	m.rt[d.ID] = dr
	m.mu.Unlock()
	t0 := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)
	var oct uint64
	step := func(sec int, mbps float64, oper int) []rules.Alert {
		oct += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "GE1", OperStatus: oper,
			InOctets: oct, OutOctets: oct, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	// Pre-pause baseline: 100 Mbps.
	step(0, 0, 1)
	for i := 1; i <= 4; i++ {
		step(i*60, 100, 1)
	}
	if dr.ports[1] == nil || len(dr.ports[1].in.samples) == 0 {
		t.Fatal("pre-pause baseline was not built")
	}

	// Pause: runtime state goes away, configuration stays.
	d.Ports[0].Paused = true
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	if len(dr.ports) != 0 || len(m.Snapshot()[0].Live) != 0 {
		t.Fatalf("paused port kept runtime state: ports=%v live=%v", dr.ports, m.Snapshot()[0].Live)
	}
	// A sample arriving for a paused port (poll already in flight when it
	// was paused) is ignored entirely.
	if al := m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "GE1", OperStatus: 2,
		InOctets: oct + 1<<40, Counter64: true}}, t0.Add(10*time.Minute)); len(al) != 0 || len(dr.ports) != 0 {
		t.Fatalf("paused port ingested a sample: alerts=%v ports=%v", al, dr.ports)
	}

	// Resume long after, with the link down and counters far ahead: the
	// first sample only seeds the baseline (no rate, no alert).
	d.Ports[0].Paused = false
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	oct += 1 << 40 // traffic that flowed while paused
	if al := step(3600, 0, 2); len(al) != 0 {
		t.Fatalf("first sample after resume alerted: %v", al)
	}
	if st := dr.ports[1].status; st.HasIn || st.HasOut {
		t.Fatalf("first sample after resume produced a rate: %+v", st)
	}
	// Traffic now runs at 1000 Mbps, ten times the pre-pause baseline:
	// it must become the new baseline, not a surge alert.
	for i := 1; i <= 5; i++ {
		if al := step(3600+i*60, 1000, 1); len(al) != 0 {
			t.Fatalf("post-resume level alerted against the old baseline: %v", al)
		}
	}
}

// The paused flag round-trips through the saved configuration (settings
// kept), is omitted when false so old files stay byte-compatible in
// shape, and old files without it load as not paused.
func TestPausedSurvivesConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portmon.json")
	m := New(path)
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "public",
		Enabled: true, IntervalSec: 60, Confirm: 2,
		Ports: []PortRule{
			{Index: 1, Name: "GE1", Tag: "uplink", Enabled: true, Paused: true, MinMbps: 50, UpPct: 50},
			{Index: 2, Name: "GE2", Enabled: true, MinMbps: 10},
		}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"paused": true`); n != 1 {
		t.Fatalf("saved config has %d paused flags, want 1:\n%s", n, raw)
	}
	fresh := New(path)
	if err := fresh.Load(); err != nil {
		t.Fatal(err)
	}
	ports := fresh.Snapshot()[0].Ports
	if !ports[0].Paused || ports[0].Tag != "uplink" || ports[0].MinMbps != 50 || ports[1].Paused {
		t.Fatalf("paused/settings did not round-trip: %+v", ports)
	}

	// A configuration written before pausing existed loads unpaused.
	old := `[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"public","enabled":true,` +
		`"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","enabled":true,"min_mbps":50}]}]`
	if err := writeTestFile(path, old); err != nil {
		t.Fatal(err)
	}
	legacy := New(path)
	if err := legacy.Load(); err != nil {
		t.Fatal(err)
	}
	if legacy.Snapshot()[0].Ports[0].Paused {
		t.Fatal("legacy config loaded as paused")
	}
	if b, _ := json.Marshal(PortRule{Index: 1, Enabled: true}); strings.Contains(string(b), "paused") {
		t.Fatalf("unpaused port must omit the flag: %s", b)
	}
}
