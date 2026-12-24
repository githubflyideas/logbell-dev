package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func alertAt(rule, key, host string, at time.Time) rules.Alert {
	return rules.Alert{Time: at, Rule: rule, Key: key, Host: host, Addr: "10.0.0.1",
		Count: 1, Window: "5m", Level: "warning", Severity: "warning", Message: "down"}
}

func TestAckSilenceSuppressesRenotifyUntilRecovery(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	a := alertAt("Port down", "sw1", "sw1", now)
	if !s.PrepareAlert(&a) {
		t.Fatal("first alert must notify")
	}
	s.AddAlert(a)
	if _, err := s.AckAlert("Port down", "sw1", "ops", "replacing the optical module", now.Add(time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// the acked one is marked acknowledged in the list
	if got := s.Alerts(); len(got) != 1 || got[0].AckedBy != "ops" || got[0].AckNote != "replacing the optical module" {
		t.Fatalf("acked overlay: %+v", got)
	}
	// same event firing again: recorded and marked, not notified
	b := alertAt("Port down", "sw1", "sw1", now.Add(11*time.Minute))
	if s.PrepareAlert(&b) || b.AckedBy != "ops" {
		t.Fatalf("renotify must be suppressed and marked: %+v", b)
	}
	s.AddAlert(b)
	// other events are unaffected
	c := alertAt("Port down", "sw2", "sw2", now.Add(12*time.Minute))
	if !s.PrepareAlert(&c) {
		t.Fatal("other incident must notify")
	}
	// recovery: not notified (the acker knows); it ends the silence but
	// keeps the ack, so the acknowledged card never reappears unacked
	r := alertAt("Port down", "sw1", "sw1", now.Add(20*time.Minute))
	r.Recovered = true
	if s.PrepareAlert(&r) {
		t.Fatal("recovery of acked incident must not notify")
	}
	if acks := s.Acks(now.Add(21 * time.Minute)); len(acks) != 1 || acks[0].Until != nil {
		t.Fatalf("recovery must end the silence and keep the ack: %+v", acks)
	}
	if got := s.Alerts(); len(got) == 0 || got[len(got)-1].AckedBy != "ops" {
		t.Fatalf("acknowledged card must stay acknowledged after recovery: %+v", got)
	}
	// a new event after recovery notifies as usual
	d := alertAt("Port down", "sw1", "sw1", now.Add(30*time.Minute))
	if !s.PrepareAlert(&d) || d.AckedBy != "" {
		t.Fatalf("new incident after recovery must notify: %+v", d)
	}
}

func TestAckExpiryAndUnack(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	if _, err := s.AckAlert("r", "k", "ops", "", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	a := alertAt("r", "k", "k", now.Add(30*time.Minute))
	if s.PrepareAlert(&a) {
		t.Fatal("within ack window must not notify")
	}
	b := alertAt("r", "k", "k", now.Add(2*time.Hour))
	if !s.PrepareAlert(&b) {
		t.Fatal("expired ack must notify again")
	}
	if acks := s.Acks(now.Add(2 * time.Hour)); len(acks) != 1 {
		t.Fatalf("expired silence ack stays listed (it still marks the acked alert): %+v", acks)
	}
	// manual cancel
	if _, err := s.AckAlert("r", "k", "ops", "", time.Time{}, now); err != nil {
		t.Fatal(err)
	}
	if !s.Unack("r", "k") || s.Unack("r", "k") {
		t.Fatal("unack must report existence")
	}
	c := alertAt("r", "k", "k", now.Add(time.Minute))
	if !s.PrepareAlert(&c) {
		t.Fatal("after unack must notify")
	}
	// validation: empty rule/key, expired time, over-long note
	if _, err := s.AckAlert("", "k", "ops", "", time.Time{}, now); err == nil {
		t.Error("empty rule must fail")
	}
	if _, err := s.AckAlert("r", "k", "ops", "", now.Add(-time.Hour), now); err == nil {
		t.Error("past until must fail")
	}
	if _, err := s.AckAlert("r", "k", "ops", strings.Repeat("x", 501), time.Time{}, now); err == nil {
		t.Error("long comment must fail")
	}
}

func TestMuteScopesAndExpiry(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// mute by device
	m, warns, err := s.CreateMute(Mute{Host: "sw1", EndsAt: now.Add(2 * time.Hour), Reason: "replace the board", CreatedBy: "ops"}, now)
	if err != nil || len(warns) != 0 || !m.Active {
		t.Fatalf("create mute: %+v %v %v", m, warns, err)
	}
	a := alertAt("Port down", "sw1", "sw1", now.Add(time.Minute))
	if s.PrepareAlert(&a) || !a.Muted {
		t.Fatalf("muted host alert must be marked, not notified: %+v", a)
	}
	s.AddAlert(a) // still stored as usual
	if got := s.Alerts(); len(got) != 1 || !got[0].Muted {
		t.Fatalf("muted alert must be recorded marked: %+v", got)
	}
	b := alertAt("Port down", "sw2", "sw2", now.Add(time.Minute))
	if !s.PrepareAlert(&b) {
		t.Fatal("other host must notify")
	}
	// after the window ends notifications resume, and it no longer appears in the list
	c := alertAt("Port down", "sw1", "sw1", now.Add(3*time.Hour))
	if !s.PrepareAlert(&c) || c.Muted {
		t.Fatal("after mute expiry must notify")
	}
	if len(s.Mutes(now.Add(3*time.Hour))) != 0 {
		t.Fatal("expired mute must be cleaned")
	}
	// mute by rule (device unrestricted)
	if _, _, err := s.CreateMute(Mute{Rule: "login failed", EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	d := alertAt("login failed", "sw9", "sw9", now.Add(time.Minute))
	if s.PrepareAlert(&d) || !d.Muted {
		t.Fatal("rule-scoped mute must match any host")
	}
	e := alertAt("Port down", "sw9", "sw9", now.Add(time.Minute))
	if !s.PrepareAlert(&e) {
		t.Fatal("other rule must notify")
	}
	// a not-yet-started window is not in effect, but is listed
	if _, _, err := s.CreateMute(Mute{StartsAt: now.Add(24 * time.Hour), EndsAt: now.Add(26 * time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	f := alertAt("Port down", "sw1", "sw1", now.Add(time.Minute))
	if !s.PrepareAlert(&f) {
		t.Fatal("future mute must not suppress yet")
	}
	found := false
	for _, mm := range s.Mutes(now) {
		if !mm.Active {
			found = true
		}
	}
	if !found {
		t.Fatal("upcoming mute must be listed inactive")
	}
}

func TestMuteWarningsAndValidation(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// full scope + over 7 days: two warnings, not blocked
	_, warns, err := s.CreateMute(Mute{EndsAt: now.Add(8 * 24 * time.Hour), CreatedBy: "ops"}, now)
	if err != nil || len(warns) != 2 {
		t.Fatalf("all-scope long mute warnings: %v %v", warns, err)
	}
	if _, _, err := s.CreateMute(Mute{StartsAt: now, EndsAt: now, CreatedBy: "ops"}, now); err == nil {
		t.Error("ends<=starts must fail")
	}
	if _, _, err := s.CreateMute(Mute{EndsAt: now.Add(91 * 24 * time.Hour), CreatedBy: "ops"}, now); err == nil {
		t.Error(">90d mute must fail with guidance")
	}
	// delete
	ms := s.Mutes(now)
	if len(ms) != 1 || !s.DeleteMute(ms[0].ID) || s.DeleteMute(ms[0].ID) {
		t.Fatal("delete mute must report existence")
	}
}

func TestShadowUnaffectedAndHealthCounts(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	if _, _, err := s.CreateMute(Mute{EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AckAlert("r", "k", "ops", "", time.Time{}, now); err != nil {
		t.Fatal(err)
	}
	sh := alertAt("r", "k", "k", now.Add(time.Minute))
	sh.Shadow = true
	if s.PrepareAlert(&sh) || sh.Muted || sh.AckedBy != "" {
		t.Fatalf("shadow must not get handling marks: %+v", sh)
	}
	// a muted live alert still counts toward rule health (honest counting)
	a := alertAt("r", "k", "k", now.Add(2*time.Minute))
	s.PrepareAlert(&a)
	s.AddAlert(a)
	h := s.RuleHealthFor([]rules.Rule{{Name: "r", Enabled: true}}, now.Add(3*time.Minute))
	if len(h) != 1 || h[0].Alerts7d != 1 {
		t.Fatalf("muted/acked alerts must still count in health: %+v", h)
	}
}

func TestHandlingPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.AckAlert("r", "k", "ops", "In progress", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateMute(Mute{Host: "sw1", EndsAt: now.Add(2 * time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if acks := s2.Acks(now); len(acks) != 1 || acks[0].AckedBy != "ops" {
		t.Fatalf("ack must survive restart: %+v", acks)
	}
	if mutes := s2.Mutes(now); len(mutes) != 1 || mutes[0].Host != "sw1" || !mutes[0].Active {
		t.Fatalf("mute must survive restart: %+v", mutes)
	}
	a := alertAt("r", "k", "sw1", now.Add(time.Minute))
	if s2.PrepareAlert(&a) || !a.Muted || a.AckedBy != "ops" {
		t.Fatalf("handling must apply after restart: %+v", a)
	}
}

func TestAckUpdateAndOverlayScope(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// an old event alert (yesterday) must not be impersonated by today's ack
	old := alertAt("r", "k", "k", now.Add(-24*time.Hour))
	s.AddAlert(old)
	cur := alertAt("r", "k", "k", now)
	s.AddAlert(cur)
	if _, err := s.AckAlert("r", "k", "alice", "looking first", time.Time{}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got := s.Alerts()
	if len(got) != 2 || got[0].AckedBy != "alice" || got[1].AckedBy != "alice" {
		t.Fatalf("overlay must mark every same-group card up to the ack: %+v", got)
	}
	// re-acking updates acker and note, does not create two entries
	if _, err := s.AckAlert("r", "k", "bob", "taken over", now.Add(4*time.Hour), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	acks := s.Acks(now.Add(3 * time.Minute))
	if len(acks) != 1 || acks[0].AckedBy != "bob" || acks[0].Comment != "taken over" || acks[0].Until == nil {
		t.Fatalf("re-ack must update in place: %+v", acks)
	}
	// history queries get the ack marker too
	rows, err := s.QueryAlerts(t.Context(), AlertQuery{Limit: 10})
	if err != nil || len(rows) != 2 || rows[0].AckedBy != "bob" || rows[1].AckedBy != "bob" {
		t.Fatalf("history overlay: %v %+v", err, rows)
	}
}

func TestMuteMatchesAddrAndKey(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// mute by source IP: alert Host is the device name and Addr the IP, and it must still hit
	if _, _, err := s.CreateMute(Mute{Host: "10.0.0.1", EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	a := alertAt("r", "sw1 Gi0/1", "sw1", now.Add(time.Minute))
	if s.PrepareAlert(&a) || !a.Muted {
		t.Fatal("mute by addr must match")
	}
	// mute by group key (traffic alert keys contain the port)
	s2 := open(t, 0)
	if _, _, err := s2.CreateMute(Mute{Host: "sw1 Gi0/1", EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	b := alertAt("r", "sw1 Gi0/1", "sw1", now.Add(time.Minute))
	if s2.PrepareAlert(&b) || !b.Muted {
		t.Fatal("mute by group key must match")
	}
	c := alertAt("r", "sw1 Gi0/2", "sw1", now.Add(time.Minute))
	c.Addr = "10.0.0.2"
	if !s2.PrepareAlert(&c) {
		t.Fatal("different port key must notify")
	}
	// rule+device double scope: both must match to mute
	s3 := open(t, 0)
	if _, _, err := s3.CreateMute(Mute{Rule: "r1", Host: "sw1", EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	d := alertAt("r2", "sw1", "sw1", now.Add(time.Minute))
	if !s3.PrepareAlert(&d) {
		t.Fatal("rule mismatch must notify")
	}
	e := alertAt("r1", "sw2", "sw2", now.Add(time.Minute))
	e.Addr = "10.0.0.2"
	if !s3.PrepareAlert(&e) {
		t.Fatal("host mismatch must notify")
	}
	f := alertAt("r1", "sw1", "sw1", now.Add(time.Minute))
	if s3.PrepareAlert(&f) || !f.Muted {
		t.Fatal("both scopes matching must mute")
	}
	// an over-long reason errors
	if _, _, err := s3.CreateMute(Mute{EndsAt: now.Add(time.Hour), Reason: strings.Repeat("x", 501), CreatedBy: "ops"}, now); err == nil {
		t.Error("long reason must fail")
	}
}

// Source silence records are ordinary info: PrepareAlert never lets them
// notify, and ack/mute handling leaves no marker on them.
func TestSilenceInfoRecordNeverNotifies(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	seedSource(t, s, "sw1", "10.0.0.1", 30, now.Add(-98*time.Minute), 2*time.Minute)
	if err := s.SetSourceThreshold("10.0.0.1", 30); err != nil {
		t.Fatal(err)
	}
	alerts := s.SilenceCheck(now)
	if len(alerts) != 1 {
		t.Fatalf("silence note expected: %+v", alerts)
	}
	a := alerts[0]
	if s.PrepareAlert(&a) {
		t.Fatal("silence info record must never notify")
	}
	if a.Muted || a.AckedBy != "" {
		t.Fatalf("silence info record must carry no handling marker: %+v", a)
	}
	s.AddAlert(a)
	// even an ack on the same rule+key does not mark the info record
	if _, err := s.AckAlert(a.Rule, a.Key, "ops", "device under maintenance", now.Add(time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := s.Alerts(); len(got) != 1 || got[0].AckedBy != "" || !got[0].NoNotify {
		t.Fatalf("info record must stay unmarked: %+v", got)
	}
	s.Add(logAt("sw1", "10.0.0.1", "back", 6, now.Add(2*time.Minute)))
	s.Flush()
	rec := s.SilenceCheck(now.Add(3 * time.Minute))
	if len(rec) != 1 || !rec[0].Recovered {
		t.Fatalf("recovery expected: %+v", rec)
	}
	r := rec[0]
	if s.PrepareAlert(&r) {
		t.Fatal("silence recovery must not notify")
	}
}

func TestHandlingListingsAndMergedMarking(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	// several acks newest-first by creation; the expired one is cleared when listing
	for i, rule := range []string{"r1", "r2", "r3"} {
		until := time.Time{}
		if rule == "r2" {
			until = now.Add(time.Hour)
		}
		if _, err := s.AckAlert(rule, "k", "ops", "", until, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	acks := s.Acks(now.Add(30 * time.Minute))
	if len(acks) != 3 || acks[0].Rule != "r3" || acks[2].Rule != "r1" {
		t.Fatalf("acks newest first: %+v", acks)
	}
	acks = s.Acks(now.Add(2 * time.Hour))
	if len(acks) != 3 {
		t.Fatalf("expired silence ack stays listed, it still marks the acked alert: %+v", acks)
	}
	// several windows sorted by start time; finished ones cleared
	if _, _, err := s.CreateMute(Mute{Host: "b", StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateMute(Mute{Host: "a", EndsAt: now.Add(30 * time.Minute), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	mutes := s.Mutes(now)
	if len(mutes) != 2 || mutes[0].Host != "a" || !mutes[0].Active || mutes[1].Active {
		t.Fatalf("mutes sorted with active flags: %+v", mutes)
	}
	if mutes := s.Mutes(now.Add(3 * time.Hour)); len(mutes) != 0 {
		t.Fatalf("ended mutes must be cleaned: %+v", mutes)
	}
	// alerts merged by smart analysis get handling markers too (visibility); they never notify anyway
	if _, _, err := s.CreateMute(Mute{EndsAt: now.Add(time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	m := alertAt("r2", "k", "k", now.Add(time.Minute))
	m.Merged = "k Device restart"
	if s.PrepareAlert(&m) || !m.Muted || m.AckedBy != "ops" {
		t.Fatalf("merged alert must carry handling marks: %+v", m)
	}
	s.AddAlert(m)
	if got := s.Alerts(); len(got) != 1 || !got[0].Muted || got[0].Merged == "" {
		t.Fatalf("merged+muted recorded: %+v", got)
	}
	// acking a never-fired event with an explicit silence (pre-ack): its first firing inside the silence is suppressed
	s2 := open(t, 0)
	if _, err := s2.AckAlert("future", "sw1", "ops", "known issue", now.Add(2*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	f := alertAt("future", "sw1", "sw1", now.Add(time.Hour))
	if s2.PrepareAlert(&f) || f.AckedBy != "ops" {
		t.Fatalf("pre-ack must suppress first fire: %+v", f)
	}
}

// Default ack covers current same-group cards only: the next firing of the
// same event still notifies and is not marked acknowledged, while the
// acked one stays marked. An explicit 10-minute silence holds repeats
// inside the window only.
func TestAckDefaultNoSilence(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	a := alertAt("r", "k", "k", now)
	s.AddAlert(a)
	if _, err := s.AckAlert("r", "k", "ops", "", time.Time{}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b := alertAt("r", "k", "k", now.Add(2*time.Minute))
	if !s.PrepareAlert(&b) || b.AckedBy != "" {
		t.Fatalf("default ack must not silence the next firing: %+v", b)
	}
	s.AddAlert(b)
	got := s.Alerts()
	if len(got) != 2 || got[0].AckedBy != "" || got[1].AckedBy != "ops" {
		t.Fatalf("only the acked alert is marked: %+v", got)
	}
	// explicit silence: repeats inside 10 minutes held, after it notify
	if _, err := s.AckAlert("r", "k", "ops", "", now.Add(12*time.Minute), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c := alertAt("r", "k", "k", now.Add(5*time.Minute))
	if s.PrepareAlert(&c) || c.AckedBy != "ops" {
		t.Fatalf("inside chosen silence must be held and marked: %+v", c)
	}
	d := alertAt("r", "k", "k", now.Add(13*time.Minute))
	if !s.PrepareAlert(&d) || d.AckedBy != "" {
		t.Fatalf("after chosen silence must notify unmarked: %+v", d)
	}
}

// ackCovers table: only the acked alert itself, plus repeats strictly
// inside an explicitly chosen silence window.
func TestAckCoversTable(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	until := now.Add(10 * time.Minute)
	cases := []struct {
		name string
		ack  Ack
		at   time.Time
		want bool
	}{
		{"acked alert, no silence", Ack{Since: now}, now, true},
		{"later firing, no silence", Ack{Since: now}, now.Add(time.Minute), false},
		{"earlier alert, no silence", Ack{Since: now}, now.Add(-time.Minute), true},
		{"acked alert, silence", Ack{Since: now, Until: &until}, now, true},
		{"inside silence", Ack{Since: now, Until: &until}, now.Add(5 * time.Minute), true},
		{"at silence end", Ack{Since: now, Until: &until}, until, false},
		{"after silence", Ack{Since: now, Until: &until}, now.Add(11 * time.Minute), false},
		{"before acked alert, silence set", Ack{Since: now, Until: &until}, now.Add(-time.Minute), true},
		{"acked alert, permanent", Ack{Since: now, Permanent: true}, now, true},
		{"later firing, permanent", Ack{Since: now, Permanent: true}, now.Add(24 * time.Hour), true},
		{"earlier alert, permanent", Ack{Since: now, Permanent: true}, now.Add(-time.Minute), true},
	}
	for _, c := range cases {
		if got := ackCovers(c.ack, c.at); got != c.want {
			t.Errorf("%s: ackCovers = %v, want %v", c.name, got, c.want)
		}
	}
}

// A permanent ack ("this kind no longer notifies") is an explicit opt-in: it
// holds every later firing, recovery does not clear it, and only a manual
// unack re-enables notification. sinceOverride pins coverage to the clicked
// older card.
func TestAckPermanentSurvivesRecoveryAndSinceOverride(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	a1 := alertAt("link-down", "sw1/Gi0/1", "sw1", t0)
	s.AddAlert(a1)
	a2 := alertAt("link-down", "sw1/Gi0/1", "sw1", t0.Add(5*time.Minute))
	s.AddAlert(a2)
	// Ack the older card permanently, ten minutes after it fired.
	ack, err := s.AckAlertAt("link-down", "sw1/Gi0/1", "ops", "stop notifying this type", time.Time{}, t0.Add(10*time.Minute), true, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !ack.Permanent || ack.Until != nil {
		t.Fatalf("permanent ack must have no expiry: %+v", ack)
	}
	// Both the clicked card and the later firing show acknowledged+permanent,
	// in the recent list and in history queries.
	got := s.Alerts()
	if len(got) != 2 || got[0].AckedBy != "ops" || !got[0].AckPermanent || got[1].AckedBy != "ops" || !got[1].AckPermanent {
		t.Fatalf("permanent overlay must cover acked and later firings: %+v", got)
	}
	rows, err := s.QueryAlerts(context.Background(), AlertQuery{Limit: 10})
	if err != nil || len(rows) != 2 || !rows[0].AckPermanent || !rows[1].AckPermanent {
		t.Fatalf("history overlay must copy AckPermanent: %v %+v", err, rows)
	}
	// Recovery is held and does not clear a permanent ack.
	rec := alertAt("link-down", "sw1/Gi0/1", "sw1", t0.Add(20*time.Minute))
	rec.Recovered = true
	if s.PrepareAlert(&rec) || !rec.AckPermanent {
		t.Fatalf("recovery under permanent ack must be held and marked: %+v", rec)
	}
	if acks := s.Acks(t0.Add(21 * time.Minute)); len(acks) != 1 || !acks[0].Permanent {
		t.Fatalf("permanent ack must survive recovery: %+v", acks)
	}
	// A later firing is still suppressed.
	a3 := alertAt("link-down", "sw1/Gi0/1", "sw1", t0.Add(30*time.Minute))
	if s.PrepareAlert(&a3) || a3.AckedBy != "ops" || !a3.AckPermanent {
		t.Fatalf("later firing must stay suppressed by permanent ack: %+v", a3)
	}
	// Only a manual unack re-enables notification.
	if !s.Unack("link-down", "sw1/Gi0/1") {
		t.Fatal("unack permanent")
	}
	a4 := alertAt("link-down", "sw1/Gi0/1", "sw1", t0.Add(40*time.Minute))
	if !s.PrepareAlert(&a4) || a4.AckedBy != "" || a4.AckPermanent {
		t.Fatalf("after unack must notify unmarked: %+v", a4)
	}
}

// Log search fallbacks: a multi-token query whose words are not adjacent in
// the raw line still matches (AND), a matched rule's name is searchable via
// the recorded matches, and the matches round-trip through storage. No
// explicit Flush: a latest-first query flushes the write queue itself.
func TestQueryLogsMultiTokenAndMatchesFallback(t *testing.T) {
	s := open(t, 7)
	t0 := time.Now()
	msg := syslog.Parse("<187>Dec 22 11:00:00 core-sw1 %BGP-3-NOTIFICATION: peer 10.1.1.1 neighbor state changed to Down", "10.0.0.1", t0)
	msg.Matches = []syslog.RuleMatch{{
		Index:      2,
		Rule:       "BGP neighbor flapping",
		Keywords:   []string{"BGP-3-NOTIFICATION", "Down"},
		PushStatus: "pushed",
	}}
	s.Add(msg)
	res, err := s.QueryLogs(context.Background(), LogQuery{Text: "bgp down", MaxSev: -1, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 {
		t.Fatalf("multi-token search must match 1 log, got %d", len(res))
	}
	if len(res[0].Matches) != 1 || res[0].Matches[0].Index != 2 || res[0].Matches[0].PushStatus != "pushed" {
		t.Fatalf("matches must persist and round-trip: %+v", res[0].Matches)
	}
	res2, err := s.QueryLogs(context.Background(), LogQuery{Text: "neighbor flapping", MaxSev: -1, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res2) != 1 {
		t.Fatalf("rule-name search via matches must find 1 log, got %d", len(res2))
	}
}

// A database written before the permanent/matches columns existed opens
// cleanly: both columns are backfilled (main DB and shard), old acks and
// logs stay readable, and permanent acks work afterwards.
func TestPermanentAndMatchesMigrationFromOldSchema(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	oldLogs := `CREATE TABLE logs (
		id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, dev_ts INTEGER, source TEXT NOT NULL,
		input TEXT, host TEXT, severity INTEGER NOT NULL, vendor TEXT, module TEXT,
		mnemonic TEXT, message TEXT, raw TEXT NOT NULL, fields TEXT, events TEXT,
		known INTEGER NOT NULL)`
	mkOld := func(path string, stmts ...string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for _, q := range stmts {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	mkOld(filepath.Join(dir, "logbell.db"), oldLogs,
		`CREATE TABLE alert_acks (
			rule TEXT NOT NULL, key TEXT NOT NULL, acked_by TEXT NOT NULL,
			comment TEXT NOT NULL DEFAULT '', since INTEGER NOT NULL,
			created_at INTEGER NOT NULL, until INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule, key)) WITHOUT ROWID`,
		`INSERT INTO alert_acks VALUES('r','k','ops','',`+strconv.FormatInt(now.UnixMilli(), 10)+`,`+strconv.FormatInt(now.UnixMilli(), 10)+`,0)`,
		`INSERT INTO logs VALUES(1,`+strconv.FormatInt(now.UnixMilli(), 10)+`,`+strconv.FormatInt(now.UnixMilli(), 10)+`,'10.0.0.1','','sw1',6,'','','','old main line','old main line','','',1)`)
	shardPath := (&Store{shDir: filepath.Join(dir, "logs")}).shardPath(dayOf(now.UnixMilli()))
	mkOld(shardPath, oldLogs,
		`INSERT INTO logs VALUES(2,`+strconv.FormatInt(now.UnixMilli(), 10)+`,`+strconv.FormatInt(now.UnixMilli(), 10)+`,'10.0.0.1','','sw1',6,'','','','old shard line','old shard line','','',1)`)

	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if acks := s.Acks(now); len(acks) != 1 || acks[0].Permanent {
		t.Fatalf("old ack must survive migration unpermanent: %+v", acks)
	}
	if _, err := s.AckAlertAt("r", "k", "ops", "", time.Time{}, now, true, time.Time{}); err != nil {
		t.Fatalf("permanent ack after migration: %v", err)
	}
	rows, err := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 10})
	if err != nil || len(rows) != 2 {
		t.Fatalf("old main+shard logs must stay queryable: %v %+v", err, rows)
	}
}

// Multiple unacked cards in the same (rule, key) group must all clear in one
// ack up to the acknowledged timestamp, while later firings still notify.
func TestAckGroupMultiCardsAllCleared(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-11 * time.Hour)
	s.AddAlert(alertAt("Port traffic surge", "sw1/Eth1", "sw1", t0))
	s.AddAlert(alertAt("Port traffic surge", "sw1/Eth1", "sw1", t0.Add(time.Hour)))
	s.AddAlert(alertAt("Port traffic surge", "sw1/Eth1", "sw1", t0.Add(2*time.Hour)))
	if _, err := s.AckAlertAt("Port traffic surge", "sw1/Eth1", "ops", "", time.Time{},
		t0.Add(3*time.Hour), false, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got := s.Alerts()
	if len(got) != 3 {
		t.Fatalf("expected 3 alerts, got %d", len(got))
	}
	for i, a := range got {
		if a.AckedBy != "ops" {
			t.Fatalf("alert %d (%v) stayed unacked after group ack: %+v", i, a.Time, a)
		}
	}
	// A new firing after the ack must still notify (default = no silence).
	next := alertAt("Port traffic surge", "sw1/Eth1", "sw1", t0.Add(4*time.Hour))
	if !s.PrepareAlert(&next) || next.AckedBy != "" {
		t.Fatalf("firing after plain group ack must notify: %+v", next)
	}
}

// Two alert groups acknowledged one after the other both stay
// acknowledged: ack rows are keyed by (rule, key), so acking the second
// group must not knock out the first (and vice versa).
func TestAckTwoGroupsBothStayAcked(t *testing.T) {
	s := open(t, 0)
	now := time.Now().Truncate(time.Millisecond)
	a1 := alertAt("Port down", "sw1/Gi1", "sw1", now.Add(-9*time.Hour))
	a2 := alertAt("Port down", "sw2/Gi1", "sw2", now.Add(-time.Hour))
	s.AddAlert(a1)
	s.AddAlert(a2)
	ack := func(key string, since, at time.Time) {
		t.Helper()
		if _, err := s.AckAlertAt("Port down", key, "ops", "", time.Time{}, at, false, since); err != nil {
			t.Fatal(err)
		}
	}
	ackedByKey := func() map[string]string {
		out := map[string]string{}
		for _, a := range s.Alerts() {
			out[a.Key] = a.AckedBy
		}
		return out
	}
	ack("sw1/Gi1", a1.Time, now)
	if got := ackedByKey(); got["sw1/Gi1"] != "ops" || got["sw2/Gi1"] != "" {
		t.Fatalf("after acking group 1: %v", got)
	}
	ack("sw2/Gi1", a2.Time, now.Add(time.Minute))
	if got := ackedByKey(); got["sw1/Gi1"] != "ops" || got["sw2/Gi1"] != "ops" {
		t.Fatalf("acking group 2 knocked out group 1: %v", got)
	}
	if acks := s.Acks(now); len(acks) != 2 {
		t.Fatalf("want 2 ack rows, got %+v", acks)
	}
	// Re-acking either group leaves the other acknowledged too.
	ack("sw1/Gi1", a1.Time, now.Add(2*time.Minute))
	ack("sw2/Gi1", a2.Time, now.Add(3*time.Minute))
	if got := ackedByKey(); got["sw1/Gi1"] != "ops" || got["sw2/Gi1"] != "ops" {
		t.Fatalf("alternating re-acks lost an ack: %v", got)
	}
}

// One ack row per group: a re-ack carrying an earlier since (stale page,
// second tab, API client acking the older card) must not move coverage
// backward and resurrect the newer card as unacknowledged -- that made
// two cards of one group alternate: ack one, the other reappears.
func TestAckReackNeverMovesSinceBackward(t *testing.T) {
	s := open(t, 0)
	now := time.Now().Truncate(time.Millisecond)
	t1, t2 := now.Add(-9*time.Hour), now.Add(-time.Hour)
	s.AddAlert(alertAt("Port down", "sw1", "sw1", t1))
	s.AddAlert(alertAt("Port down", "sw1", "sw1", t2))
	ack := func(since, at time.Time) {
		t.Helper()
		if _, err := s.AckAlertAt("Port down", "sw1", "ops", "", time.Time{}, at, false, since); err != nil {
			t.Fatal(err)
		}
		for _, a := range s.Alerts() {
			if a.AckedBy != "ops" {
				t.Fatalf("ack since=%v left card %v unacknowledged", since, a.Time)
			}
		}
	}
	ack(t2, now)                    // ack the newer card: both covered
	ack(t1, now.Add(time.Minute))   // re-ack the older card: newer must stay covered
	ack(t2, now.Add(2*time.Minute)) // and back again: still both
	ack(t1, now.Add(3*time.Minute)) // alternating never resurrects either
	if acks := s.Acks(now); len(acks) != 1 || !acks[0].Since.Equal(t2) {
		t.Fatalf("since must stay at the latest covered card: %+v", acks)
	}
	// A firing after the covered cards still notifies (no default silence).
	next := alertAt("Port down", "sw1", "sw1", now.Add(time.Hour))
	if !s.PrepareAlert(&next) || next.AckedBy != "" {
		t.Fatalf("later firing must still notify: %+v", next)
	}
}

// A single old alert, acknowledged once, stays acknowledged across
// refreshes, a repeat firing and a recovery -- plain and with an
// explicit silence alike. Recovery ends the silence (the next incident
// notifies) but must not delete the ack and resurrect the old card.
func TestAckSingleOldAlertStaysAcked(t *testing.T) {
	for _, tc := range []struct {
		name    string
		silence time.Duration
	}{
		{"plain", 0},
		{"silence1h", time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t, 0)
			now := time.Now().Truncate(time.Millisecond)
			old := alertAt("Port down", "sw1", "sw1", now.Add(-7*time.Hour))
			s.AddAlert(old)
			var until time.Time
			if tc.silence > 0 {
				until = now.Add(tc.silence)
			}
			if _, err := s.AckAlertAt("Port down", "sw1", "ops", "", until, now, false, old.Time); err != nil {
				t.Fatal(err)
			}
			oldAcked := func(stage string) {
				t.Helper()
				for _, a := range s.Alerts() {
					if a.Time.Equal(old.Time) && a.AckedBy != "ops" {
						t.Fatalf("%s: single old acked card reappeared unacknowledged", stage)
					}
				}
			}
			oldAcked("after ack and refresh")
			next := alertAt("Port down", "sw1", "sw1", now.Add(time.Minute))
			s.PrepareAlert(&next)
			s.AddAlert(next)
			oldAcked("after repeat firing")
			rec := alertAt("Port down", "sw1", "sw1", now.Add(2*time.Minute))
			rec.Recovered = true
			s.PrepareAlert(&rec)
			s.AddAlert(rec)
			oldAcked("after recovery")
			// The next incident notifies as usual in both cases.
			again := alertAt("Port down", "sw1", "sw1", now.Add(3*time.Minute))
			if !s.PrepareAlert(&again) || again.AckedBy != "" {
				t.Fatalf("new incident after recovery must notify unmarked: %+v", again)
			}
			oldAcked("after new incident")
		})
	}
}

// Ack identity is whitespace-insensitive and since comparison is at
// millisecond precision: stray spaces in a source log's rule/key and a
// sub-millisecond alert time must not lose the acknowledgement.
func TestAckIdentityTrimAndMillisecondSince(t *testing.T) {
	s := open(t, 0)
	now := time.Now().Truncate(time.Millisecond).Add(999999 * time.Nanosecond)
	a := alertAt("Port down ", "sw2 ", "sw2", now.Add(-7*time.Hour))
	s.AddAlert(a)
	if _, err := s.AckAlertAt(a.Rule, a.Key, "ops", "", time.Time{}, now, false, a.Time); err != nil {
		t.Fatal(err)
	}
	if got := s.Alerts(); len(got) != 1 || got[0].AckedBy != "ops" {
		t.Fatalf("whitespace/sub-ms ack lost: %+v", got)
	}
	// A silence ack also holds a repeat firing carrying the same stray
	// whitespace, and unack by the untrimmed identity removes it.
	if _, err := s.AckAlertAt(a.Rule, a.Key, "ops", "", now.Add(time.Hour), now, false, a.Time); err != nil {
		t.Fatal(err)
	}
	b := alertAt("Port down ", "sw2 ", "sw2", now.Add(time.Minute))
	if s.PrepareAlert(&b) || b.AckedBy != "ops" {
		t.Fatalf("silence must hold whitespace-carrying repeat: %+v", b)
	}
	if !s.Unack(a.Rule, a.Key) {
		t.Fatal("unack by untrimmed identity must find the ack")
	}
}

// LogQuery.Rule returns only logs whose recorded matches include the rule.
func TestQueryLogsByRule(t *testing.T) {
	s := open(t, 7)
	t0 := time.Now()
	for _, rule := range []string{"BGP neighbor down", "Port down"} {
		msg := syslog.Parse("<187>Dec 22 11:00:00 core-sw1 %BGP-3-NOTIFICATION: peer Down", "10.0.0.1", t0)
		msg.Matches = []syslog.RuleMatch{{Index: 1, Rule: rule, PushStatus: "pushed"}}
		s.Add(msg)
	}
	res, err := s.QueryLogs(context.Background(), LogQuery{Rule: "BGP neighbor down", MaxSev: -1, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || len(res[0].Matches) != 1 || res[0].Matches[0].Rule != "BGP neighbor down" {
		t.Fatalf("rule filter: %+v", res)
	}
}
