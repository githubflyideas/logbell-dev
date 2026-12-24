package web

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
)

func TestHandlingEndpoints(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	viewer := e.userClient(auth.Viewer)
	now := time.Now()
	e.st.AddAlert(rules.Alert{Time: now, Rule: "Port down", Key: "sw1", Host: "sw1", Count: 1, Severity: "warning", Message: "down"})

	// A viewer can see handling state but cannot ack or mute
	if code, _ := viewer.do("GET", "/api/v1/handling", ""); code != 200 {
		t.Fatalf("viewer handling: %d", code)
	}
	if code, _ := viewer.do("POST", "/api/v1/alerts/ack", `{"rule":"Port down","key":"sw1"}`); code != 403 {
		t.Fatalf("viewer ack must be 403: %d", code)
	}
	if code, _ := viewer.do("POST", "/api/v1/mutes", `{"ends_at":"`+now.Add(time.Hour).Format(time.RFC3339)+`"}`); code != 403 {
		t.Fatalf("viewer mute must be 403: %d", code)
	}

	// An operator acks (with a default duration); the alert list marks it acknowledged
	code, m := op.do("POST", "/api/v1/alerts/ack", `{"rule":"Port down","key":"sw1","comment":"In progress","hours":24}`)
	if code != 200 || m["acked_by"] != "u-operator" || m["until"] == nil {
		t.Fatalf("ack: %d %v", code, m)
	}
	code, m = op.do("GET", "/api/v1/handling", "")
	acks, _ := m["acks"].([]any)
	if code != 200 || len(acks) != 1 {
		t.Fatalf("handling acks: %d %v", code, m)
	}
	if got := e.st.Alerts(); len(got) != 1 || got[0].AckedBy != "u-operator" {
		t.Fatalf("alert list must show ack: %+v", got)
	}
	// Validation errors carry an explanation
	if code, m := op.do("POST", "/api/v1/alerts/ack", `{"rule":"","key":""}`); code != 400 || m["error"] == nil {
		t.Errorf("empty ack: %d %v", code, m)
	}
	// Cancel the ack
	if code, m := op.do("DELETE", "/api/v1/alerts/ack?rule="+url.QueryEscape("Port down")+"&key=sw1", ""); code != 200 || m["ok"] != true {
		t.Fatalf("unack: %d %v", code, m)
	}

	// Maintenance window: a long, full-scope window warns but is not blocked
	ends := now.Add(8 * 24 * time.Hour).Format(time.RFC3339)
	code, m = op.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"all":true,"ends_at":%q,"reason":"equipment room move"}`, ends))
	warns, _ := m["warnings"].([]any)
	if code != 200 || len(warns) != 2 {
		t.Fatalf("mute warnings: %d %v", code, m)
	}
	mute, _ := m["mute"].(map[string]any)
	id := int64(mute["id"].(float64))
	if mute["active"] != true || mute["created_by"] != "u-operator" {
		t.Fatalf("mute shape: %v", mute)
	}
	// Missing end time and over-long windows error with guidance
	if code, _ := op.do("POST", "/api/v1/mutes", `{}`); code != 400 {
		t.Errorf("mute without ends_at: %d", code)
	}
	if code, _ := op.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"host":"sw1","ends_at":%q}`, now.Add(91*24*time.Hour).Format(time.RFC3339))); code != 400 {
		t.Errorf("mute >90d: %d", code)
	}
	if code, m := op.do("DELETE", fmt.Sprintf("/api/v1/mutes?id=%d", id), ""); code != 200 || m["ok"] != true {
		t.Fatalf("delete mute: %d %v", code, m)
	}

	// Handling operations appear in the audit log
	var acts []string
	for _, en := range e.aud.Recent(50) {
		acts = append(acts, en.Action)
	}
	joined := strings.Join(acts, ",")
	for _, want := range []string{"acknowledge alert", "cancel alert acknowledgement", "create maintenance window", "end maintenance window"} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit missing %q in %q", want, joined)
		}
	}
}

func TestHandlingValidationEdges(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	// Ack duration over the cap, cancelling an ack with missing parameters, deleting a window with no id
	if code, m := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k","hours":99999}`); code != 400 || m["error"] == nil {
		t.Errorf("ack hours too long: %d %v", code, m)
	}
	if code, _ := op.do("DELETE", "/api/v1/alerts/ack", ""); code != 400 {
		t.Errorf("unack without params: %d", code)
	}
	if code, _ := op.do("DELETE", "/api/v1/mutes", ""); code != 400 {
		t.Errorf("delete mute without id: %d", code)
	}
	if code, _ := op.do("DELETE", "/api/v1/mutes?id=abc", ""); code != 400 {
		t.Errorf("delete mute bad id: %d", code)
	}
	// Nonexistent ack/window: ok=false, not an error
	if code, m := op.do("DELETE", "/api/v1/alerts/ack?rule=no&key=no", ""); code != 200 || m["ok"] != false {
		t.Errorf("unack missing: %d %v", code, m)
	}
	if code, m := op.do("DELETE", "/api/v1/mutes?id=424242", ""); code != 200 || m["ok"] != false {
		t.Errorf("delete missing mute: %d %v", code, m)
	}
	// Ack in until form (until recovery: no hours/until)
	code, m := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k","comment":"until recovery"}`)
	if code != 200 || m["until"] != nil {
		t.Fatalf("ack until recovery: %d %v", code, m)
	}
	// A maintenance window starting in the future: listed but not yet active
	body := fmt.Sprintf(`{"host":"sw1","starts_at":%q,"ends_at":%q}`,
		now.Add(2*time.Hour).Format(time.RFC3339), now.Add(4*time.Hour).Format(time.RFC3339))
	code, m = op.do("POST", "/api/v1/mutes", body)
	mute, _ := m["mute"].(map[string]any)
	if code != 200 || mute["active"] != false {
		t.Fatalf("future mute: %d %v", code, m)
	}
	code, m = op.do("GET", "/api/v1/handling", "")
	mutes, _ := m["mutes"].([]any)
	if code != 200 || len(mutes) != 1 {
		t.Fatalf("handling lists future mute: %d %v", code, m)
	}
}

// "Mute everything" must be said explicitly (all:true): leaving both rule and device empty -- including whitespace only, or an empty script variable -- must not be taken as "everything".
func TestMuteAllMustBeExplicit(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	ends := time.Now().Add(time.Hour).Format(time.RFC3339)
	for _, body := range []string{
		fmt.Sprintf(`{"ends_at":%q}`, ends),
		fmt.Sprintf(`{"rule":"","host":"","ends_at":%q}`, ends),
		fmt.Sprintf(`{"rule":"  ","host":"\t","ends_at":%q}`, ends),
		fmt.Sprintf(`{"all":false,"ends_at":%q}`, ends),
	} {
		code, m := op.do("POST", "/api/v1/mutes", body)
		if code != 400 || !strings.Contains(fmt.Sprint(m), "all") {
			t.Errorf("global mute without all should get 400 and mention all: %d %v\n%s", code, m, body)
		}
	}
	// all combined with a specific scope is contradictory and also rejected
	if code, _ := op.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"all":true,"host":"sw1","ends_at":%q}`, ends)); code != 400 {
		t.Errorf("all together with host should get 400: %d", code)
	}
	// When muting fails, nothing is created
	var h map[string]any
	op.getJSON("/api/v1/handling", &h)
	if ms, _ := h["mutes"].([]any); len(ms) != 0 {
		t.Fatalf("a rejected request must not leave a maintenance window: %v", ms)
	}
	// Only an explicit all creates it
	if code, m := op.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"all":true,"ends_at":%q}`, ends)); code != 200 {
		t.Fatalf("all:true should create: %d %v", code, m)
	}
	// Naming a device does not need all
	if code, _ := op.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"host":"sw1","ends_at":%q}`, ends)); code != 200 {
		t.Fatalf("naming a device should create: %d", code)
	}
}

// Ack API: no silence_minutes means no silence (until absent); an explicit
// silence_minutes sets until; negative or over-long values are rejected
// with guidance.
func TestAckSilenceMinutesAPI(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now()
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r", Key: "k", Host: "k", Count: 1, Severity: "warning", Message: "down"})
	code, m := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k"}`)
	if code != 200 || m["until"] != nil {
		t.Fatalf("default ack must have no silence: %d %v", code, m)
	}
	code, m = op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k","silence_minutes":10}`)
	if code != 200 || m["until"] == nil {
		t.Fatalf("silence_minutes ack must set until: %d %v", code, m)
	}
	until, err := time.Parse(time.RFC3339Nano, m["until"].(string))
	if err != nil || until.Before(now.Add(9*time.Minute)) || until.After(now.Add(11*time.Minute)) {
		t.Fatalf("until should be about 10 minutes out: %v %v", m["until"], err)
	}
	if code, _ := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k","silence_minutes":-5}`); code != 400 {
		t.Errorf("negative silence_minutes must be 400: %d", code)
	}
	if code, _ := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k","silence_minutes":999999}`); code != 400 {
		t.Errorf("over-long silence_minutes must be 400: %d", code)
	}
	// a repeat firing after a default ack still notifies (PrepareAlert true)
	if code, _ := op.do("POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k"}`); code != 200 {
		t.Fatalf("re-ack default: %d", code)
	}
	b := rules.Alert{Time: now.Add(time.Minute), Rule: "r", Key: "k", Host: "k", Severity: "warning", Message: "down again"}
	if !e.st.PrepareAlert(&b) || b.AckedBy != "" {
		t.Fatalf("default ack must not hold the next firing: %+v", b)
	}
}

func TestBatchAckEndpoint(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	viewer := e.userClient(auth.Viewer)
	now := time.Now()
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r1", Key: "sw1", Host: "sw1", Severity: "warning", Message: "down"})
	e.st.AddAlert(rules.Alert{Time: now, Rule: "r2", Key: "sw2", Host: "sw2", Severity: "warning", Message: "down"})
	body := `{"items":[{"rule":"r1","key":"sw1"},{"rule":"r1","key":"sw1"},{"rule":"r2","key":"sw2"}]}`
	if code, _ := viewer.do("POST", "/api/v1/alerts/ack/batch", body); code != 403 {
		t.Fatalf("viewer batch ack must be 403: %d", code)
	}
	code, m := op.do("POST", "/api/v1/alerts/ack/batch", body)
	if code != 200 || m["count"] != float64(2) {
		t.Fatalf("batch ack dedupes to 2: %d %v", code, m)
	}
	// Default batch ack has no silence: the next firing still notifies.
	b := rules.Alert{Time: now.Add(time.Minute), Rule: "r1", Key: "sw1", Host: "sw1", Severity: "warning", Message: "again"}
	if !e.st.PrepareAlert(&b) {
		t.Fatalf("default batch ack must not silence: %+v", b)
	}
	// Permanent batch ack holds later firings.
	code, m = op.do("POST", "/api/v1/alerts/ack/batch", `{"items":[{"rule":"r2","key":"sw2"}],"permanent":true}`)
	if code != 200 || m["count"] != float64(1) {
		t.Fatalf("permanent batch ack: %d %v", code, m)
	}
	c := rules.Alert{Time: now.Add(2 * time.Minute), Rule: "r2", Key: "sw2", Host: "sw2", Severity: "warning", Message: "again"}
	if e.st.PrepareAlert(&c) || !c.AckPermanent {
		t.Fatalf("permanent batch ack must hold: %+v", c)
	}
	if code, _ := op.do("POST", "/api/v1/alerts/ack/batch", `{"items":[]}`); code != 400 {
		t.Errorf("empty batch must be 400: %d", code)
	}
}

// Two groups acknowledged alternately through the API the console uses
// both stay acknowledged in the alert list; the console refresh carries
// a sequence guard so a slow pre-ack reply cannot resurrect them.
func TestAckTwoGroupsAlternatingAPI(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	now := time.Now().Truncate(time.Millisecond)
	t1, t2 := now.Add(-9*time.Hour), now.Add(-time.Hour)
	e.st.AddAlert(rules.Alert{Time: t1, Rule: "Port down", Key: "sw1/Gi1", Host: "sw1", Severity: "warning", Message: "down"})
	e.st.AddAlert(rules.Alert{Time: t2, Rule: "Port down", Key: "sw2/Gi1", Host: "sw2", Severity: "warning", Message: "down"})
	ack := func(key string, since time.Time) {
		t.Helper()
		body := fmt.Sprintf(`{"rule":"Port down","key":%q,"since":%q,"silence_minutes":0}`, key, since.Format(time.RFC3339Nano))
		if code, m := op.do("POST", "/api/v1/alerts/ack", body); code != 200 {
			t.Fatalf("ack %s: %d %v", key, code, m)
		}
	}
	acked := func() map[string]string {
		out := map[string]string{}
		for _, a := range e.st.Alerts() {
			out[a.Key] = a.AckedBy
		}
		return out
	}
	ack("sw1/Gi1", t1)
	ack("sw2/Gi1", t2)
	if got := acked(); got["sw1/Gi1"] == "" || got["sw2/Gi1"] == "" {
		t.Fatalf("acking the second group knocked out the first: %v", got)
	}
	ack("sw1/Gi1", t1)
	ack("sw2/Gi1", t2)
	if got := acked(); got["sw1/Gi1"] == "" || got["sw2/Gi1"] == "" {
		t.Fatalf("alternating acks lost an ack: %v", got)
	}
	if js := asset(t, "app.js"); !strings.Contains(js, "REFRESH_SEQ") || !strings.Contains(js, "if(seq!==REFRESH_SEQ)return") {
		t.Fatal("console refresh must drop stale replies instead of resurrecting acked cards")
	}
}

// duration_minutes is computed from the server clock: a browser whose
// clock is behind the server still gets a window that ends after it starts.
func TestMuteDurationMinutesUsesServerClock(t *testing.T) {
	e := newEnv(t)
	op := e.userClient(auth.Operator)
	code, m := op.do("POST", "/api/v1/mutes", `{"rule":"r1","duration_minutes":60,"reason":"x"}`)
	mute, _ := m["mute"].(map[string]any)
	if code != 200 || mute["active"] != true {
		t.Fatalf("duration mute: %d %v", code, m)
	}
	starts, _ := time.Parse(time.RFC3339, fmt.Sprint(mute["starts_at"]))
	ends, _ := time.Parse(time.RFC3339, fmt.Sprint(mute["ends_at"]))
	if ends.Sub(starts) != time.Hour {
		t.Fatalf("window length = %v, want 1h (%v -> %v)", ends.Sub(starts), starts, ends)
	}
}
