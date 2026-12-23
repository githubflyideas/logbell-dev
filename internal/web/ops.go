package web

import (
	"encoding/json"
	"net/http"
)

// APIVersion is the version of the external API; paths look like /api/v1/... . Only incompatible changes bump the version.
const APIVersion = "v1"

// These three endpoints need no login, for load balancers, Prometheus, and integrating systems to probe; they contain no hostname, settings, or credentials.
func (s *Server) registerOps(mux *http.ServeMux) {
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("GET /api/v1/version", s.version)
}

// readyz: ready only when logs can be received, stored, and the audit log written; other degradations (e.g. a dead notification channel) do not affect readiness.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	rep := s.Health()
	var failed []string
	for _, c := range rep.Checks {
		if !c.OK && c.Fatal {
			failed = append(failed, c.Name)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if len(failed) > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"ready": false, "failed": failed}) // only fails when the client has gone away
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ready": true}) // only fails when the client has gone away
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	v := s.Version
	if v == "" {
		v = "dev"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"product": "LogBell", "version": v, "api": APIVersion}) // only fails when the client has gone away
}
