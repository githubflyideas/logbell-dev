package web

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func seedLogs(t *testing.T, e *env, n int) {
	t.Helper()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < n; i++ {
		host := "sw1"
		sev := 6
		if i%2 == 1 {
			host, sev = "sw2", 3
		}
		e.st.Add(syslog.Message{Time: base.Add(time.Duration(i) * time.Second), Host: host, Severity: sev, Message: fmt.Sprintf("line %d marker", i), Raw: fmt.Sprintf("line %d marker", i)})
	}
	e.st.Flush()
}

func TestLogHistoryQuery(t *testing.T) {
	e := newEnv(t)
	seedLogs(t, e, 10)
	c := e.client()
	c.login("admin", adminPass)
	count := func(q url.Values) int {
		var rows []map[string]any
		c.getJSON("/api/v1/logs?"+q.Encode(), &rows)
		return len(rows)
	}
	cases := []struct {
		name string
		q    url.Values
		want int
	}{
		{"all", url.Values{}, 10},
		{"host", url.Values{"host": {"sw2"}}, 5},
		{"severity", url.Values{"max_severity": {"3"}}, 5},
		{"keyword", url.Values{"q": {"line 7"}}, 1},
		{"limit", url.Values{"limit": {"3"}}, 3},
		{"future window", url.Values{"from": {time.Now().Add(time.Hour).Format("2006-01-02T15:04")}}, 0},
		{"bad number falls back to default", url.Values{"limit": {"abc"}}, 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := count(tc.q); got != tc.want {
				t.Fatalf("%v → %d rows, want %d", tc.q, got, tc.want)
			}
		})
	}
	for _, path := range []string{"/api/v1/logs?from=yesterday", "/api/v1/logs?to=2026-13-45", "/api/v1/alerts/history?from=x"} {
		if code, m := c.do("GET", path, ""); code != 400 || errCode(m) != ErrValidation {
			t.Errorf("%s: %d %v", path, code, m)
		}
	}
}

func TestLogHistoryPagination(t *testing.T) {
	e := newEnv(t)
	seedLogs(t, e, 25)
	c := e.client()
	c.login("admin", adminPass)
	seen := map[float64]bool{}
	before := ""
	for page := 0; page < 10; page++ {
		var rows []map[string]any
		c.getJSON("/api/v1/logs?limit=10"+before, &rows)
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			id := r["id"].(float64)
			if seen[id] {
				t.Fatalf("row %v returned on two pages", id)
			}
			seen[id] = true
			before = fmt.Sprintf("&before=%d", int64(id))
		}
	}
	if len(seen) != 25 {
		t.Fatalf("paging saw %d of 25 rows", len(seen))
	}
}

func TestAlertHistory(t *testing.T) {
	e := newEnv(t)
	for _, h := range []string{"a", "b", "a"} {
		e.st.AddAlert(alertFor(h))
	}
	e.st.Flush()
	c := e.client()
	c.login("admin", adminPass)
	var rows []map[string]any
	c.getJSON("/api/v1/alerts/history?host=a", &rows)
	if len(rows) != 2 {
		t.Fatalf("host filter: %d", len(rows))
	}
	rows = nil
	c.getJSON("/api/v1/alerts/history?q=Gi1/0/7&limit=1", &rows)
	if len(rows) != 1 {
		t.Fatalf("limit: %d", len(rows))
	}
}

func TestParseTime(t *testing.T) {
	for _, in := range []string{"2026-12-05", "2026-12-05T10:00", "2026-12-05T10:00:30", "2026-12-05T10:00:30+08:00"} {
		if _, ok := parseTime(in); !ok {
			t.Errorf("%q should parse", in)
		}
	}
	if tm, ok := parseTime(""); !ok || !tm.IsZero() {
		t.Errorf("empty means unbounded: %v %v", tm, ok)
	}
	for _, in := range []string{"12/05/2026", "2026-12", "tomorrow", "2026-02-30"} {
		if _, ok := parseTime(in); ok {
			t.Errorf("%q should be rejected", in)
		}
	}
}

func TestQueryFailedMapsTimeoutTo503(t *testing.T) {
	w := newRecorder()
	queryFailed(w, contextDeadline())
	if w.Code != 503 || errCode(w.json()) != "query_timeout" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = newRecorder()
	queryFailed(w, fmt.Errorf("disk on fire"))
	if w.Code != 500 || errCode(w.json()) != ErrInternal {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
