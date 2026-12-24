package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

// Handling outlet: normal alerts notify; after ack, the same event is only recorded, not notified; in a maintenance window it is only recorded and marked;
// notifications resume after unack / window end. Pushes are counted with a local webhook receiver.
func TestEmitAlertHandling(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	targets := []notify.Target{{Type: "webhook", URL: srv.URL, Enabled: true}}

	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	mk := func(at time.Time) rules.Alert {
		return rules.Alert{Time: at, Rule: "Port down", Key: "sw1", Host: "sw1", Count: 1,
			Level: "warning", Severity: "warning", Message: "Gi0/1 down"}
	}

	emitAlert(st, targets, nil, mk(now))
	notify.Default.Wait()
	if hits.Load() != 1 {
		t.Fatalf("normal alert must notify, hits=%d", hits.Load())
	}

	// default ack covers current same-group cards only: the next firing still notifies
	if _, err := st.AckAlert("Port down", "sw1", "ops", "In progress", time.Time{}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	emitAlert(st, targets, nil, mk(now.Add(11*time.Minute)))
	notify.Default.Wait()
	if hits.Load() != 2 {
		t.Fatalf("default ack must not silence renotify, hits=%d", hits.Load())
	}
	if got := st.Alerts(); len(got) != 2 || got[0].AckedBy != "" || got[1].AckedBy != "ops" {
		t.Fatalf("acked card marked, later firing not: %+v", got)
	}
	// an explicitly chosen silence holds repeats inside the window, marked
	if _, err := st.AckAlert("Port down", "sw1", "ops", "In progress", now.Add(30*time.Minute), now.Add(12*time.Minute)); err != nil {
		t.Fatal(err)
	}
	emitAlert(st, targets, nil, mk(now.Add(20*time.Minute)))
	notify.Default.Wait()
	if hits.Load() != 2 {
		t.Fatalf("silenced renotify must not notify, hits=%d", hits.Load())
	}
	if got := st.Alerts(); len(got) != 3 || got[0].AckedBy != "ops" {
		t.Fatalf("silenced alert must be recorded marked: %+v", got)
	}

	if !st.Unack("Port down", "sw1") {
		t.Fatal("unack")
	}
	if _, _, err := st.CreateMute(store.Mute{Host: "sw1", EndsAt: now.Add(2 * time.Hour), CreatedBy: "ops"}, now); err != nil {
		t.Fatal(err)
	}
	emitAlert(st, targets, nil, mk(now.Add(30*time.Minute)))
	notify.Default.Wait()
	if hits.Load() != 2 {
		t.Fatalf("muted alert must not notify, hits=%d", hits.Load())
	}
	if got := st.Alerts(); len(got) != 4 || !got[0].Muted {
		t.Fatalf("muted alert must be recorded marked: %+v", got)
	}

	// notifications resume outside the window; an incident-marked alert notifies too (no fault merging)
	emitAlert(st, targets, nil, mk(now.Add(3*time.Hour)))
	marked := mk(now.Add(3 * time.Hour))
	marked.Merged = "sw1 Device restart"
	emitAlert(st, targets, nil, marked)
	notify.Default.Wait()
	if hits.Load() != 4 {
		t.Fatalf("after mute expiry must notify, incident-marked must notify too, hits=%d", hits.Load())
	}
	if got := st.Alerts(); len(got) != 6 {
		t.Fatalf("every alert recorded: %d", len(got))
	}
}

// A no-notify info record (source silence) is stored but never pushed,
// even with an enabled channel.
func TestEmitAlertNoNotifyRecordOnly(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	targets := []notify.Target{{Type: "webhook", URL: srv.URL, Enabled: true}}

	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	emitAlert(st, targets, nil, rules.Alert{Time: time.Now(), Rule: "Source silent", Key: "10.0.0.1",
		Count: 1, Window: "-", Level: "info", Severity: "info", Source: "silence", NoNotify: true,
		Message: "source 10.0.0.1 has sent no log for 40m0s"})
	notify.Default.Wait()
	if hits.Load() != 0 {
		t.Fatalf("no-notify info record must not be pushed, hits=%d", hits.Load())
	}
	if got := st.Alerts(); len(got) != 1 || !got[0].NoNotify || got[0].Severity != "info" {
		t.Fatalf("info record must be stored: %+v", got)
	}
}

// Push detail names the channels actually sent to, so the log detail can show
// at a glance whether mail/message went out and where.
func TestEmitAlertPushDetailNamesChannels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	targets := []notify.Target{
		{Type: "wecom", Name: "ops", URL: srv.URL, Enabled: true},
		{Type: "smtp", Name: "mailbox", Enabled: false},
	}
	status, detail := emitAlert(st, targets, nil, rules.Alert{Time: time.Now(), Rule: "r", Key: "k", Host: "h", Count: 1, Level: "warning", Severity: "warning", Message: "m"})
	notify.Default.Wait()
	if status != "pushed" || detail != "Pushed to WeCom(ops)" {
		t.Fatalf("detail must name enabled channels only, got %q %q", status, detail)
	}
	status, detail = emitAlert(st, []notify.Target{{Type: "smtp", Enabled: false}}, nil,
		rules.Alert{Time: time.Now(), Rule: "r2", Key: "k2", Host: "h", Count: 1, Level: "warning", Severity: "warning", Message: "m"})
	if status != "no_channel" || detail == "" {
		t.Fatalf("no enabled channel must say so, got %q %q", status, detail)
	}
}
