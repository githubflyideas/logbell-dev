package web

import (
	"net/http"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Backtest limits: scan at most 100,000 entries, run at most 15 seconds; beyond that, honestly report the result as incomplete instead of pretending it is complete.
const (
	backtestMaxScan = 100000
	backtestBudget  = 15 * time.Second
)

// backtestRules backtests rules against historical logs (preview before saving): a dry-engine replay that does not affect live state, notifications, or the audit log.
func (s *Server) backtestRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules []rules.Rule `json:"rules"`
		Hours int          `json:"hours"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Hours == 0 {
		req.Hours = 24
	}
	if req.Hours != 1 && req.Hours != 24 && req.Hours != 168 {
		httpErr(w, "hours must be 1, 24 or 168 (7 days)")
		return
	}
	if req.Rules == nil {
		req.Rules = s.Settings.Get().Rules
	}
	bt, err := rules.NewBacktester(req.Rules)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	now := time.Now()
	from := now.Add(-time.Duration(req.Hours) * time.Hour)
	deadline := time.Now().Add(backtestBudget)
	timedOut := false
	n := 0
	scanned, truncated, err := s.Store.ScanLogs(r.Context(), from, now, backtestMaxScan, func(m syslog.Message) bool {
		bt.Feed(m)
		n++
		if n%1000 == 0 && time.Now().After(deadline) {
			timedOut = true
			return false
		}
		return true
	})
	if err != nil && r.Context().Err() == nil {
		jsonErr(w, http.StatusInternalServerError, ErrSaveFailed, "backtest scan failed: "+err.Error())
		return
	}
	resp := map[string]any{
		"hours": req.Hours, "scanned": scanned, "truncated": truncated,
		"results": bt.Results(), "warnings": rules.Warnings(req.Rules),
	}
	if truncated {
		if timedOut {
			resp["partial_reason"] = "the 15-second time budget was exceeded; only the earlier logs were tested and the result is incomplete"
		} else {
			resp["partial_reason"] = "the scan limit of 100,000 logs was exceeded; only the earliest 100,000 were tested and the result is incomplete"
		}
	}
	writeJSON(w, resp)
}
