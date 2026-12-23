package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// Health check: a listener that failed to start means unhealthy, and every item is listed.
func TestHealthReportsEveryCheck(t *testing.T) {
	e := newEnv(t)
	rep := e.s.Health()
	names := map[string]bool{}
	for _, c := range rep.Checks {
		names[c.Name] = true
	}
	for _, want := range []string{"syslog_listener", "processing_queue", "audit_integrity", "notify_channels", "disk", "archive", "inputs"} {
		if !names[want] {
			t.Errorf("health check is missing %s: %v", want, names)
		}
	}
}

// Handler panic: return 500 JSON without internal details; deliberately aborted requests are not counted as errors.
func TestRecovererReturns500(t *testing.T) {
	h := recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom secret") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("should return 500 without leaking the panic content: %d %s", rec.Code, rec.Body.String())
	}
	abort := recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }))
	rec = httptest.NewRecorder()
	abort.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code == 500 {
		t.Errorf("ErrAbortHandler must not write a 500")
	}
}

// Create rule from this log: empty content gets 400; a real log line yields vendor, host, and optional keywords.
func TestSuggestRuleInput(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for _, body := range []string{`{"line":""}`, `{"line":"   "}`, `{}`, `{`} {
		if code, _ := c.do("POST", "/api/v1/rules/suggest", body); code != 400 {
			t.Errorf("%q => %d", body, code)
		}
	}
	line := `<38>Dec  4 10:00:00 web01 sshd[9]: Failed password for root from 203.0.113.7 port 22 ssh2`
	b, _ := json.Marshal(map[string]string{"line": line})
	code, m := c.do("POST", "/api/v1/rules/suggest", string(b))
	if code != 200 || m["host"] != "web01" {
		t.Fatalf("suggest: %d %v", code, m)
	}
	kws, _ := m["keywords"].([]any)
	if len(kws) == 0 {
		t.Fatalf("should offer keywords: %v", m)
	}
	if code, _ := e.client().do("POST", "/api/v1/rules/suggest", string(b)); code != http.StatusUnauthorized {
		t.Errorf("must not be usable when logged out: %d", code)
	}
}

// Backtest: scan only logs in the time range; invalid rules get 400; no hours defaults to 24 hours.
func TestBacktestWindowAndValidation(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	now := time.Now()
	line := func(at time.Time) {
		e.st.Add(syslog.Parse("<187>"+at.Format("Jan _2 15:04:05")+" sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "10.0.0.1", at))
	}
	line(now.Add(-30 * time.Minute))
	line(now.Add(-5 * time.Hour))
	e.st.Flush()
	rule := `[{"name":"Port","events":["port_down"]}]`
	code, m := c.do("POST", "/api/v1/rules/backtest", `{"hours":1,"rules":`+rule+`}`)
	if code != 200 || m["scanned"] != float64(1) {
		t.Fatalf("1 hour should scan only 1 entry: %d %v", code, m)
	}
	code, m = c.do("POST", "/api/v1/rules/backtest", `{"rules":`+rule+`}`)
	if code != 200 || m["scanned"] != float64(2) || m["hours"] != float64(24) {
		t.Fatalf("default 24 hours should scan 2 entries: %d %v", code, m)
	}
	if code, _ := c.do("POST", "/api/v1/rules/backtest", `{"hours":24,"rules":[{"name":"","events":["port_down"]}]}`); code != 400 {
		t.Errorf("rule with no name: %d", code)
	}
	if code, _ := e.client().do("POST", "/api/v1/rules/backtest", `{}`); code != http.StatusUnauthorized {
		t.Errorf("logged out: %d", code)
	}
}
