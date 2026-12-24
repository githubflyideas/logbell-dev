package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/health"
	"github.com/githubflyideas/logbell/internal/store"
)

// storageCheck reports database write state: a failed disk write means logs are being lost, and external monitoring must see that.
func storageCheck(st *store.Store) health.Check {
	ok, detail := st.Health()
	return health.Check{Name: "storage", OK: ok, Fatal: true, Detail: detail}
}

func auditWriteCheck(a *audit.Log) health.Check {
	ok, detail := a.WriteHealth()
	return health.Check{Name: "audit_write", OK: ok, Fatal: true, Detail: detail}
}

// Time parameters accept RFC3339 (2026-12-05T10:00:00+08:00) or the browser datetime-local format (in server local time).
func parseTime(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, true
	}
	for _, f := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(f, v, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func intParam(r *http.Request, k string, def int64) int64 {
	n, err := strconv.ParseInt(r.URL.Query().Get(k), 10, 64)
	if err != nil {
		return def
	}
	return n
}

// queryTimeout caps one history query: give up past it, so one slow query cannot drag down the database.
const queryTimeout = 20 * time.Second

func queryFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		jsonErr(w, http.StatusServiceUnavailable, "query_timeout", "the query timed out (over 20 seconds): narrow the time range or add conditions such as device or event")
		return
	}
	jsonErr(w, http.StatusInternalServerError, ErrInternal, "query failed: "+err.Error())
}

// queryLogs queries historical logs: from, to, q (keyword), host, max_severity, event, rule, before (paging), limit.
func (s *Server) queryLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, ok1 := parseTime(q.Get("from"))
	to, ok2 := parseTime(q.Get("to"))
	if !ok1 || !ok2 {
		httpErr(w, "invalid time format; expected 2026-12-05T10:00")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rows, err := s.Store.QueryLogs(ctx, store.LogQuery{From: from, To: to, Text: q.Get("q"), Host: q.Get("host"),
		MaxSev: int(intParam(r, "max_severity", -1)), Event: q.Get("event"), Rule: q.Get("rule"), BeforeID: intParam(r, "before", 0), Limit: int(intParam(r, "limit", 200))})
	if err != nil {
		queryFailed(w, err)
		return
	}
	writeJSON(w, rows)
}

// queryAlerts queries historical alerts: from, to, q, host, before, limit.
func (s *Server) queryAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, ok1 := parseTime(q.Get("from"))
	to, ok2 := parseTime(q.Get("to"))
	if !ok1 || !ok2 {
		httpErr(w, "invalid time format; expected 2026-12-05T10:00")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rows, err := s.Store.QueryAlerts(ctx, store.AlertQuery{From: from, To: to, Text: q.Get("q"), Host: q.Get("host"),
		BeforeID: intParam(r, "before", 0), Limit: int(intParam(r, "limit", 200))})
	if err != nil {
		queryFailed(w, err)
		return
	}
	writeJSON(w, rows)
}
