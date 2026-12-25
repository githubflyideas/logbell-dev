package web

import (
	"net/http"
	"strconv"
	"time"

	"github.com/githubflyideas/logbell/internal/settings"
)

// listIncidents returns first-class incidents filtered by state ("active",
// "firing", "acked", "resolved", or empty for all) along with summary stats
// and live pre-notification digest telemetry. since leaves out those that ended before it.
func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = 0 // missing or invalid: the store applies its default limit
	}
	var since time.Time
	if v := r.URL.Query().Get("since"); v != "" {
		if since, err = time.Parse(time.RFC3339, v); err != nil {
			httpErr(w, "since must be a time such as 2026-12-24T08:00:00Z")
			return
		}
	}
	now := time.Now()
	resp := map[string]any{
		"incidents": s.Store.ListIncidentsSince(state, since, limit),
		"stats":     s.Store.IncidentStats(now),
	}
	if s.DigestStats != nil {
		resp["digest"] = s.DigestStats()
	}
	writeJSON(w, resp)
}

// ackIncident acknowledges an active incident by ID.
func (s *Server) ackIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpErr(w, "invalid incident id")
		return
	}
	var req struct {
		Comment        string    `json:"comment"`
		SilenceMinutes float64   `json:"silence_minutes"`
		Hours          float64   `json:"hours"`
		Until          time.Time `json:"until"`
		Permanent      bool      `json:"permanent"`
	}
	if !decode(w, r, &req) {
		return
	}
	now := time.Now()
	until, errMsg := ackUntil(now, req.SilenceMinutes, req.Hours, req.Until, req.Permanent)
	if errMsg != "" {
		httpErr(w, errMsg)
		return
	}
	in, err := s.Store.AckIncidentByID(id, sessionOf(r).User, req.Comment, until, now, req.Permanent)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, in)
}

// resolveIncident manually resolves an active incident by ID.
func (s *Server) resolveIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpErr(w, "invalid incident id")
		return
	}
	in, err := s.Store.ResolveIncidentByID(id, sessionOf(r).User, time.Now())
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, in)
}

// getDigest returns the persisted alert digest settings along with live telemetry.
func (s *Server) getDigest(w http.ResponseWriter, r *http.Request) {
	cfg := s.DigestDefault
	if cfg == (settings.DigestConfig{}) {
		cfg = settings.DefaultDigest()
	}
	if cur := s.Settings.Get().Digest; cur != nil {
		cfg = *cur
	}
	resp := map[string]any{
		"enabled":      cfg.Enabled,
		"wait_sec":     cfg.WaitSec,
		"interval_sec": cfg.IntervalSec,
	}
	if s.DigestStats != nil {
		resp["stats"] = s.DigestStats()
	}
	writeJSON(w, resp)
}

// putDigest updates and hot-applies alert storm digest settings (admin only).
func (s *Server) putDigest(w http.ResponseWriter, r *http.Request) {
	var req settings.DigestConfig
	if !decode(w, r, &req) {
		return
	}
	norm, err := settings.NormalizeDigest(req)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := s.Settings.SetDigest(norm); err != nil {
		httpErr(w, err.Error())
		return
	}
	if s.OnDigestChange != nil {
		s.OnDigestChange(norm)
	}
	writeJSON(w, norm)
}
