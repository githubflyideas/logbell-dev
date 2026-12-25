package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

var rec0 = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

func openRecovery(t *testing.T, dir string) *Store {
	t.Helper()
	st, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func raise(t *testing.T, st *Store, at time.Time, rule, key string, faults ...string) bool {
	t.Helper()
	a := rules.Alert{Time: at, Rule: rule, Key: key, Host: "sw1", Addr: "10.0.0.1", Level: "err", Severity: "warning", Source: "syslog", Message: key, Faults: faults}
	notify := st.PrepareAlert(&a)
	st.AddAlert(a)
	return notify
}

func states(st *Store) string {
	var out []string
	for _, in := range st.ListIncidents("", 100) {
		s := fmt.Sprintf("%s=%s", in.Key, in.State)
		if in.ResolvedBy != "" {
			s += in.ResolvedBy
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// A port that came back used to stay listed as a problem until somebody closed it by hand.
func TestIncidentEndsWhenThePortIsBack(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	raise(t, st, rec0, "Port down", "sw1 Gi2", "sw1 port gi2")
	if in := st.ListIncidents("active", 10); len(in) != 2 || !in[0].AutoRecovers || in[0].Source != "syslog" {
		t.Fatalf("%+v", in)
	}
	if got := st.Recover([]string{"sw1 port gi9"}, rec0.Add(time.Minute)); got != nil {
		t.Fatalf("another port: %+v", got)
	}
	if got := st.Recover(nil, rec0); got != nil {
		t.Fatalf("nothing: %+v", got)
	}
	got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(5*time.Minute))
	if len(got) != 1 || got[0].Key != "sw1 Gi1" || got[0].State != IncidentResolved || got[0].Silenced {
		t.Fatalf("%+v", got)
	}
	in, err := st.GetIncident(got[0].ID)
	if err != nil || in.State != IncidentResolved || in.ResolvedBy != ResolvedByRecovery || in.MTTRSec != 300 || in.AutoRecovers {
		t.Fatalf("%+v %v", in, err)
	}
	if s := states(st); s != "sw1 Gi2=firing sw1 Gi1=resolved@recovery" {
		t.Fatal(s)
	}
	if got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(6*time.Minute)); got != nil {
		t.Fatalf("over only once: %+v", got)
	}
	if s := st.IncidentStats(rec0.Add(time.Hour)); s.Firing != 1 || s.Resolved24h != 1 || s.AvgMTTRSec != 300 {
		t.Fatalf("%+v", s)
	}
	// The next time is a new incident.
	raise(t, st, rec0.Add(time.Hour), "Port down", "sw1 Gi1", "sw1 port gi1")
	if n := len(st.ListIncidents("active", 10)); n != 2 {
		t.Fatalf("%d active", n)
	}
}

// One incident about several neighbours ends with the last of them, not with the first.
func TestIncidentWaitsForEverythingItNames(t *testing.T) {
	dir := t.TempDir()
	st := openRecovery(t, dir)
	raise(t, st, rec0, "BGP down", "r1", "r1 bgp 10.0.0.1")
	raise(t, st, rec0.Add(time.Second), "BGP down", "r1", "r1 bgp 10.0.0.2")
	raise(t, st, rec0.Add(2*time.Second), "BGP down", "r1", "r1 bgp 10.0.0.1")
	if got := st.Recover([]string{"r1 bgp 10.0.0.1"}, rec0.Add(time.Minute)); got != nil {
		t.Fatalf("10.0.0.2 is still down: %+v", got)
	}
	if err := st.Close(); err != nil { // what is still down survives a restart
		t.Fatal(err)
	}
	st = openRecovery(t, dir)
	if got := st.Recover([]string{"r1 bgp 10.0.0.1"}, rec0.Add(2*time.Minute)); got != nil {
		t.Fatalf("it was back already: %+v", got)
	}
	if got := st.Recover([]string{"r1 bgp 10.0.0.2"}, rec0.Add(3*time.Minute)); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	// Once an alert does not say what it is about, no log can end the incident.
	raise(t, st, rec0.Add(time.Hour), "BGP down", "r1", "r1 bgp 10.0.0.1")
	raise(t, st, rec0.Add(time.Hour), "BGP down", "r1")
	if got := st.Recover([]string{"r1 bgp 10.0.0.1"}, rec0.Add(2*time.Hour)); got != nil {
		t.Fatalf("%+v", got)
	}
	if in := st.ListIncidents("active", 1); len(in) != 1 || in[0].AutoRecovers {
		t.Fatalf("%+v", in)
	}
}

// Incidents of 3.7.x carry no such names, also when they go on under the new version.
func TestIncidentsOfEarlierVersions(t *testing.T) {
	dir := t.TempDir()
	st := openRecovery(t, dir)
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	if _, err := st.db.Exec(`ALTER TABLE incidents DROP COLUMN faults; ALTER TABLE incidents DROP COLUMN source; ALTER TABLE incidents DROP COLUMN resolved_by`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openRecovery(t, dir)
	if in := st.ListIncidents("active", 10); len(in) != 1 || in[0].AutoRecovers || in[0].Key != "sw1 Gi1" {
		t.Fatalf("%+v", in)
	}
	raise(t, st, rec0.Add(time.Minute), "Port down", "sw1 Gi1", "sw1 port gi1")
	if got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(time.Hour)); got != nil {
		t.Fatalf("its earlier part is unknown: %+v", got)
	}
	if n := st.CloseQuiet(rec0.Add(20 * time.Hour)); n != 0 {
		t.Fatalf("%d closed too early", n)
	}
	if n := st.CloseQuiet(rec0.Add(8 * 24 * time.Hour)); n != 1 {
		t.Fatalf("%d closed", n)
	}
}

func TestQuietIncidentsClose(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	raise(t, st, rec0, "Device restart", "r1")
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	snmp := rules.Alert{Time: rec0, Rule: "Traffic", Key: "sw1 Gi3", Source: "traffic", Severity: "warning"}
	st.PrepareAlert(&snmp)
	raise(t, st, rec0, "Login", "r2")
	if _, err := st.AckAlert("Login", "r2", "ops", "", rec0.Add(30*time.Hour), rec0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := st.CloseQuiet(rec0.Add(23 * time.Hour)); n != 0 {
		t.Fatalf("%d closed within a day", n)
	}
	if n := st.CloseQuiet(rec0.Add(25 * time.Hour)); n != 1 { // the login is silenced for 30 hours, the port can still come back
		t.Fatalf("%d closed: %s", n, states(st))
	}
	in := st.ListIncidents("resolved", 10)
	if len(in) != 1 || in[0].Key != "r1" || in[0].ResolvedBy != ResolvedByQuiet || !in[0].ResolvedAt.Equal(rec0) {
		t.Fatalf("it ended when it was last heard of: %+v", in)
	}
	if n := st.CloseQuiet(rec0.Add(8 * 24 * time.Hour)); n != 2 {
		t.Fatalf("%d closed after a week: %s", n, states(st))
	}
	if in := st.ListIncidents("active", 10); len(in) != 1 || in[0].Source != "traffic" || !in[0].AutoRecovers {
		t.Fatalf("a measured problem lasts until it is measured to be over: %+v", in)
	}
	if s := st.IncidentStats(rec0.Add(time.Hour)); s.AvgMTTRSec != 0 {
		t.Fatalf("closing for silence is not repair time: %+v", s)
	}
}

// A recovery ends a silence, and says that there was one, so that it is not announced either.
func TestRecoveryEndsTheSilence(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	if _, err := st.AckAlert("Port down", "sw1 Gi1", "ops", "", rec0.Add(8*time.Hour), rec0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	probe := rules.Alert{Rule: "Port down", Key: "sw1 Gi1", Host: "sw1"}
	if !st.Held(&probe, rec0.Add(time.Hour)) || st.Held(&probe, rec0.Add(9*time.Hour)) {
		t.Fatal("silenced for eight hours")
	}
	got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(time.Hour))
	if len(got) != 1 || !got[0].Silenced {
		t.Fatalf("%+v", got)
	}
	if !raise(t, st, rec0.Add(2*time.Hour), "Port down", "sw1 Gi1", "sw1 port gi1") {
		t.Fatal("the next time is a new problem and must notify")
	}
	if _, _, err := st.CreateMute(Mute{Host: "sw1", EndsAt: rec0.Add(5 * time.Hour)}, rec0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !st.Held(&probe, rec0.Add(4*time.Hour)) || st.Held(&probe, rec0.Add(6*time.Hour)) {
		t.Fatal("a maintenance window holds what is waiting")
	}
}

// "This kind no longer notifies" stays in force after a recovery; the next incident must not look like an open problem.
func TestNewIncidentUnderAPermanentAcknowledgement(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	if _, err := st.AckAlertAt("Port down", "sw1 Gi1", "ops", "printer", time.Time{}, rec0.Add(time.Minute), true, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(time.Hour)); len(got) != 1 || !got[0].Silenced {
		t.Fatalf("%+v", got)
	}
	if raise(t, st, rec0.Add(2*time.Hour), "Port down", "sw1 Gi1", "sw1 port gi1") {
		t.Fatal("must not notify")
	}
	in := st.ListIncidents("active", 10)
	if len(in) != 1 || in[0].State != IncidentAcked || in[0].AckedBy != "ops" || in[0].AckComment != "printer" || !in[0].AckPermanent || in[0].SuppressedCount != 1 {
		t.Fatalf("%+v", in)
	}
}

// Alerts of an incident that is over carry the time it ended, in the live list and in the history.
func TestAlertsShowThatTheyAreOver(t *testing.T) {
	st := openRecovery(t, t.TempDir())
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	raise(t, st, rec0.Add(time.Minute), "Port down", "sw1 Gi1", "sw1 port gi1")
	raise(t, st, rec0.Add(time.Minute), "Port down", "sw1 Gi2", "sw1 port gi2")
	raise(t, st, rec0, "Device restart", "r1")
	st.CloseQuiet(rec0.Add(30 * time.Hour))
	back := rec0.Add(31 * time.Hour)
	st.Recover([]string{"sw1 port gi1"}, back)
	raise(t, st, back.Add(time.Hour), "Port down", "sw1 Gi1", "sw1 port gi1")
	check := func(where string, list []rules.Alert) {
		t.Helper()
		over := 0
		for _, a := range list {
			if a.RecoveredAt == nil {
				continue
			}
			over++
			if a.Key != "sw1 Gi1" || !a.RecoveredAt.Equal(back) || a.Time.After(back) {
				t.Errorf("%s: %+v", where, a)
			}
		}
		if over != 2 || len(list) != 5 {
			t.Errorf("%s: %d of %d alerts are over, want 2 of 5", where, over, len(list))
		}
	}
	check("live", st.Alerts())
	rows, err := st.QueryAlerts(t.Context(), AlertQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var list []rules.Alert
	for _, r := range rows {
		list = append(list, r.Alert)
	}
	check("history", list)
}

func TestFaultListIsBounded(t *testing.T) {
	var many []string
	for i := range maxFaults + 1 {
		many = append(many, fmt.Sprintf("f%d", i))
	}
	if got := addFaults("", many); got != unknownFault {
		t.Fatalf("%d bytes", len(got))
	}
	if got := addFaults("a", []string{"b\nc", "a"}); got != "a\nb c" {
		t.Fatalf("%q", got)
	}
}

// Closed by hand while the port was down: its return changes nothing.
func TestRecoveryAfterManualClose(t *testing.T) {
	st := openRecovery(t, filepath.Join(t.TempDir(), "d"))
	raise(t, st, rec0, "Port down", "sw1 Gi1", "sw1 port gi1")
	id := st.ListIncidents("active", 1)[0].ID
	in, err := st.ResolveIncidentByID(id, "ops", rec0.Add(time.Minute))
	if err != nil || in.ResolvedBy != "ops" {
		t.Fatalf("%+v %v", in, err)
	}
	if ids := st.waiting([]string{"sw1 port gi1"}); len(ids) != 0 {
		t.Fatalf("%v", ids)
	}
	st.rememberFaults(id, "sw1 port gi1") // as if the recovery was already on its way
	if got := st.Recover([]string{"sw1 port gi1"}, rec0.Add(2*time.Minute)); got != nil {
		t.Fatalf("%+v", got)
	}
	if s := states(st); s != "sw1 Gi1=resolvedops" {
		t.Fatal(s)
	}
}
