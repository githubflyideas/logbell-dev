package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
)

// Regression tests for the transplanted batch ack: the item cap, silence
// handling shared with the single ack, deduplication keeping the latest
// since, and skipped invalid items.

// ackUntil resolves silence the same way for single and batch acks.
func TestAckUntilResolutionTable(t *testing.T) {
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.Local)
	explicit := now.Add(2 * time.Hour)
	cases := []struct {
		name      string
		minutes   float64
		hours     float64
		until     time.Time
		permanent bool
		want      time.Time
		wantErr   bool
	}{
		{"nothing means no silence", 0, 0, time.Time{}, false, time.Time{}, false},
		{"minutes", 30, 0, time.Time{}, false, now.Add(30 * time.Minute), false},
		{"fractional minutes", 1.5, 0, time.Time{}, false, now.Add(90 * time.Second), false},
		{"hours", 0, 4, time.Time{}, false, now.Add(4 * time.Hour), false},
		{"minutes win over hours", 30, 4, time.Time{}, false, now.Add(30 * time.Minute), false},
		{"explicit until wins", 30, 4, explicit, false, explicit, false},
		{"negative minutes", -1, 0, time.Time{}, false, time.Time{}, true},
		{"negative minutes even when permanent", -1, 0, time.Time{}, true, time.Time{}, true},
		{"minutes at the 90 day cap", 60 * 24 * 90, 0, time.Time{}, false, now.Add(90 * 24 * time.Hour), false},
		{"minutes past the cap", 60*24*90 + 1, 0, time.Time{}, false, time.Time{}, true},
		{"hours at the 90 day cap", 0, 24 * 90, time.Time{}, false, now.Add(90 * 24 * time.Hour), false},
		{"hours past the cap", 0, 24*90 + 1, time.Time{}, false, time.Time{}, true},
		{"permanent ignores silence fields", 999999, 999999, explicit, true, time.Time{}, false},
	}
	for _, c := range cases {
		got, errMsg := ackUntil(now, c.minutes, c.hours, c.until, c.permanent)
		if c.wantErr {
			if errMsg == "" {
				t.Errorf("%s: want a validation error, got until=%v", c.name, got)
			}
			continue
		}
		if errMsg != "" || !got.Equal(c.want) {
			t.Errorf("%s: got (%v, %q), want %v", c.name, got, errMsg, c.want)
		}
	}
}

// The batch cap is a hard limit: 500 items pass, 501 are rejected whole.
func TestBatchAckCapBoundary(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	build := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"items":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"rule":"r","key":"k%d"}`, i)
		}
		b.WriteString(`]}`)
		return b.String()
	}
	if code, m := op.do("POST", "/api/v1/alerts/ack/batch", build(maxBatchAckItems+1)); code != 400 || m["error"] == nil {
		t.Fatalf("over-cap batch must be 400 with an explanation: %d %v", code, m)
	}
	code, m := op.do("POST", "/api/v1/alerts/ack/batch", build(maxBatchAckItems))
	if code != 200 || m["count"] != float64(maxBatchAckItems) {
		t.Fatalf("at-cap batch must ack all items: %d %v", code, m)
	}
	if acks, _ := m["acks"].([]any); len(acks) != maxBatchAckItems {
		t.Fatalf("response must list every ack, got %d", len(acks))
	}
}

// A batch silence holds repeat firings for every item until it expires;
// invalid silences are rejected before anything is acked.
func TestBatchAckSilence(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	for _, k := range []string{"sw1", "sw2"} {
		e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: k, Host: k, Severity: "warning", Message: "down"})
	}
	code, m := op.do("POST", "/api/v1/alerts/ack/batch",
		`{"items":[{"rule":"r","key":"sw1"},{"rule":"r","key":"sw2"}],"silence_minutes":30,"comment":"maintenance"}`)
	if code != 200 || m["count"] != float64(2) {
		t.Fatalf("batch silence ack: %d %v", code, m)
	}
	for _, k := range []string{"sw1", "sw2"} {
		b := rules.Alert{Time: now.Add(time.Minute), Rule: "r", Key: k, Host: k, Severity: "warning", Message: "again"}
		if e.st.PrepareAlert(&b) || b.AckNote != "maintenance" || b.AckPermanent {
			t.Fatalf("batch silence must hold %s with the comment: %+v", k, b)
		}
		after := rules.Alert{Time: now.Add(31 * time.Minute), Rule: "r", Key: k, Host: k, Severity: "warning", Message: "later"}
		if !e.st.PrepareAlert(&after) {
			t.Fatalf("batch silence for %s must expire: %+v", k, after)
		}
	}
	for _, body := range []string{
		`{"items":[{"rule":"r","key":"sw1"}],"silence_minutes":-5}`,
		`{"items":[{"rule":"r","key":"sw1"}],"silence_minutes":999999}`,
		`{"items":[{"rule":"r","key":"sw1"}],"hours":99999}`,
	} {
		if code, _ := op.do("POST", "/api/v1/alerts/ack/batch", body); code != 400 {
			t.Errorf("invalid batch silence must be 400: %s -> %d", body, code)
		}
	}
}

// Permanent batch ack ignores silence fields entirely (no expiry), while a
// negative silence is still a validation error.
func TestBatchAckPermanentIgnoresSilence(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down"})
	code, m := op.do("POST", "/api/v1/alerts/ack/batch",
		`{"items":[{"rule":"r","key":"sw1"}],"permanent":true,"silence_minutes":999999}`)
	if code != 200 || m["count"] != float64(1) {
		t.Fatalf("permanent batch ack must ignore the silence cap: %d %v", code, m)
	}
	acks, _ := m["acks"].([]any)
	ack, _ := acks[0].(map[string]any)
	if ack["permanent"] != true || ack["until"] != nil {
		t.Fatalf("permanent batch ack shape: %v", ack)
	}
	b := rules.Alert{Time: now.Add(24 * time.Hour), Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "again"}
	if e.st.PrepareAlert(&b) || !b.AckPermanent {
		t.Fatalf("permanent batch ack must hold a day later: %+v", b)
	}
	if code, _ := op.do("POST", "/api/v1/alerts/ack/batch",
		`{"items":[{"rule":"r","key":"sw1"}],"permanent":true,"silence_minutes":-1}`); code != 400 {
		t.Errorf("negative silence must be 400 even when permanent: %d", code)
	}
}

// Duplicate items merge keeping the latest since (an omitted since means the
// most recent alert), so acking two cards of the same event clears both;
// whitespace is trimmed and invalid items are skipped, with the count saying
// what was acked.
func TestBatchAckDedupeLatestSinceAndSkipsInvalid(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	older := now.Add(-10 * time.Minute)
	e.st.AddAlert(rules.Alert{Time: older, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down"})
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down again"})
	body := fmt.Sprintf(`{"items":[
		{"rule":"r","key":"sw1","since":%q},
		{"rule":" r ","key":" sw1 ","since":%q},
		{"rule":"","key":"sw1"},
		{"rule":"r","key":"  "},
		{"rule":"r","key":"sw1"}
	],"permanent":true}`, now.Format(time.RFC3339Nano), older.Format(time.RFC3339Nano))
	code, m := op.do("POST", "/api/v1/alerts/ack/batch", body)
	if code != 200 || m["count"] != float64(1) {
		t.Fatalf("duplicates and invalid items must collapse to one ack: %d %v", code, m)
	}
	got := e.st.Alerts()
	if len(got) != 2 || !got[0].AckPermanent || !got[1].AckPermanent {
		t.Fatalf("latest since must cover both cards: %+v", got)
	}
	// A batch with no valid item at all is an error, not a silent no-op.
	if code, m := op.do("POST", "/api/v1/alerts/ack/batch",
		`{"items":[{"rule":"","key":""},{"rule":" ","key":"sw1"}]}`); code != 400 || m["error"] == nil {
		t.Fatalf("all-invalid batch must be 400: %d %v", code, m)
	}
}

// The single ack endpoint accepts permanent + since the same way, so acking
// an older card permanently covers it and every later firing.
func TestSingleAckPermanentWithSince(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	older := now.Add(-10 * time.Minute)
	e.st.AddAlert(rules.Alert{Time: older, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down"})
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down again"})
	body := fmt.Sprintf(`{"rule":"r","key":"sw1","permanent":true,"since":%q,"comment":"known"}`,
		older.Format(time.RFC3339Nano))
	code, m := op.do("POST", "/api/v1/alerts/ack", body)
	if code != 200 || m["permanent"] != true || m["until"] != nil || m["comment"] != "known" {
		t.Fatalf("single permanent ack: %d %v", code, m)
	}
	got := e.st.Alerts()
	if len(got) != 2 || !got[0].AckPermanent || !got[1].AckPermanent {
		t.Fatalf("since must pin coverage to the older card: %+v", got)
	}
	// The handling list exposes the permanent flag for the UI.
	code, m = op.do("GET", "/api/v1/handling", "")
	acks, _ := m["acks"].([]any)
	if code != 200 || len(acks) != 1 {
		t.Fatalf("handling list: %d %v", code, m)
	}
	if ack, _ := acks[0].(map[string]any); ack["permanent"] != true {
		t.Fatalf("handling list must expose permanent: %v", ack)
	}
}

// Duplicate batch items with explicit since values merge to the latest one:
// a plain (non-permanent) ack then clears both the older and the newer card,
// while a later firing still notifies. Keeping the earliest since would
// leave the newer card unacked.
func TestBatchAckDuplicateItemsKeepLatestSince(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	older := now.Add(-10 * time.Minute)
	e.st.AddAlert(rules.Alert{Time: older, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down"})
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down again"})
	body := fmt.Sprintf(`{"items":[
		{"rule":"r","key":"sw1","since":%q},
		{"rule":"r","key":"sw1","since":%q}
	]}`, older.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	code, m := op.do("POST", "/api/v1/alerts/ack/batch", body)
	if code != 200 || m["count"] != float64(1) {
		t.Fatalf("duplicate items must collapse to one ack: %d %v", code, m)
	}
	acks, _ := m["acks"].([]any)
	ack, _ := acks[0].(map[string]any)
	since, err := time.Parse(time.RFC3339Nano, ack["since"].(string))
	if err != nil || since.UnixMilli() != now.UnixMilli() {
		t.Fatalf("merged ack must keep the latest since %v, got %v (%v)", now, ack["since"], err)
	}
	got := e.st.Alerts()
	if len(got) != 2 || got[0].AckedBy == "" || got[1].AckedBy == "" {
		t.Fatalf("both cards must be acked: %+v", got)
	}
	next := rules.Alert{Time: now.Add(time.Minute), Rule: "r", Key: "sw1", Host: "sw1", Severity: "warning", Message: "again"}
	if !e.st.PrepareAlert(&next) || next.AckedBy != "" {
		t.Fatalf("later firing after plain batch ack must notify: %+v", next)
	}
}
