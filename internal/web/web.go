// Package web provides the embedded web console and the JSON API.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/githubflyideas/logbell/internal/archive"
	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/health"
	"github.com/githubflyideas/logbell/internal/kb"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

//go:embed static
var static embed.FS

type Server struct {
	Store          *store.Store
	Engine         *rules.Engine
	Settings       *settings.Store
	Ctx            context.Context // lifetime of the polling loops
	Auth           *auth.Store
	Audit          *audit.Log
	TLS            bool           // whether the web UI uses HTTPS (legacy behaviour without a WebTLS manager: decides cookie Secure and HSTS)
	WebTLS         *WebTLSManager // Web HTTPS mode manager (hot-switchable); when non-nil it wins
	AuditOK        bool           // whether the audit log hash chain verified at startup
	Pipeline       *syslog.Pipeline
	FileTailer     *syslog.FileTailer
	Inputs         *Inputs
	PortMon        *portmon.Monitor            // SNMP port traffic monitor; nil in tests that do not use it
	Archive        *archive.Writer             // raw-text file archive; not shown when nil (tests)
	Version        string                      // program version, returned by /api/v1/version
	DigestStats    func() any                  // optional pre-notify aggregator telemetry
	Waiting        func() []correlate.Waiting  // digests that are still being collected
	Resend         func(id int64, n int) error // sends a notification again to its n-th channel
	DigestDefault  settings.DigestConfig       // in force until one is saved: the built-in values, or those of the environment
	OnDigestChange func(settings.DigestConfig) // hot-applies alert digest toggle/windows

	portsMu   sync.Mutex // one change of the port monitor configuration at a time
	revisions revisions  // tags that let a client replace a list only if it is still the one it read
	editMu    sync.Mutex // held while a list is compared with the client's tag, saved and applied
}

func diskCheck(name string, a archive.Volume) health.Check {
	detail := "Disk space unavailable"
	if a.Known {
		detail = fmt.Sprintf("%.1f%% available (%.2f / %.2f GiB)", a.FreePct, float64(a.Free)/(1<<30), float64(a.Total)/(1<<30))
	}
	return health.Check{Name: name, OK: a.Known && !a.Low, Detail: detail}
}

// Health summarises the health checks.
func (s *Server) Health() health.Report {
	q := syslog.Stats.Queue.Load()
	down := notify.Default.Down(s.Settings.Get().Notify)
	checks := []health.Check{
		{Name: "syslog_listener", OK: syslog.Stats.Up.Load() || (s.FileTailer != nil && s.FileTailer.Status().Enabled), Fatal: true},
		{Name: "processing_queue", OK: q < syslog.QueueCap*8/10, Detail: fmt.Sprintf("%d/%d", q, syslog.QueueCap)},
		{Name: "audit_integrity", OK: s.AuditOK, Fatal: true},
		storageCheck(s.Store),
		auditWriteCheck(s.Audit),
		{Name: "notify_channels", OK: down == 0, Detail: fmt.Sprintf("%d down", down)},
	}
	if s.Archive != nil {
		a := s.Archive.Disk()
		checks = append(checks,
			diskCheck("disk", a.Program),
			diskCheck("archive_disk", archive.Volume{Known: a.Known, Low: a.Low, Free: a.Free, Total: a.Total, FreePct: a.FreePct}),
			health.Check{Name: "archive", OK: !a.Failing, Detail: fmt.Sprintf("%d lines written, %d failures", a.Lines, a.Errors)})
	}
	var bad []string
	for _, in := range s.Inputs.List() {
		if in.Addr != "" && in.Detail != "" {
			if in.Name == "syslog" && s.FileTailer != nil && s.FileTailer.Status().Enabled {
				continue
			}
			bad = append(bad, in.Name+": "+in.Detail)
		}
	}
	checks = append(checks, health.Check{Name: "inputs", OK: len(bad) == 0, Detail: strings.Join(bad, "; ")})
	for _, in := range s.Inputs.List() {
		if in.Name == "syslog-tls" {
			detail := in.Addr
			if in.MTLS {
				detail += " (mTLS)"
			}
			if in.Detail != "" {
				detail = in.Detail
			}
			checks = append(checks, health.Check{Name: "syslog_tls", OK: in.Addr == "" || in.Detail == "" && syslog.Stats.TLSUp.Load(), Detail: detail})
		}
	}
	return health.Evaluate(checks, time.Now())
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static") // fails only for an invalid path, and "static" is a fixed, valid one
	files := http.FileServer(http.FS(sub))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") { // API paths never fall through to static files: wrong method gets 405, no such endpoint (including old unversioned paths) gets 404
			for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
				req := r.Clone(r.Context())
				req.Method = m
				if _, pat := mux.Handler(req); pat != "" && pat != "GET /" {
					jsonErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "this endpoint does not support GET")
					return
				}
			}
			jsonErr(w, http.StatusNotFound, "not_found", "no such endpoint")
			return
		}
		if !serveAsset(w, r) {
			files.ServeHTTP(w, r)
		}
	})
	mux.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"store": s.Store.Stats(time.Now()), "ingest": map[string]int64{
			"received": syslog.Stats.Received.Load(), "dropped": syslog.Stats.Dropped.Load(), "kernel_dropped": syslog.Stats.KernelDropped.Load(), "store_dropped": s.Store.Dropped(), "queue": syslog.Stats.Queue.Load(),
			"filtered": syslog.Stats.Filtered.Load(), "unrecognized": syslog.Stats.Unrecognized.Load()}})
	})
	mux.HandleFunc("GET /api/v1/alerts", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Store.Alerts()) })
	mux.HandleFunc("GET /api/v1/incidents", s.listIncidents)
	mux.HandleFunc("POST /api/v1/incidents/{id}/ack", s.ackIncident)
	mux.HandleFunc("POST /api/v1/incidents/{id}/resolve", s.resolveIncident)
	mux.HandleFunc("GET /api/v1/handling", s.handling)
	mux.HandleFunc("POST /api/v1/alerts/ack", s.ackAlert)
	mux.HandleFunc("POST /api/v1/alerts/ack/batch", s.ackAlertBatch)
	mux.HandleFunc("DELETE /api/v1/alerts/ack", s.unackAlert)
	mux.HandleFunc("POST /api/v1/mutes", s.createMute)
	mux.HandleFunc("DELETE /api/v1/mutes", s.deleteMute)
	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		rs := s.Settings.Get().Rules
		w.Header().Set("ETag", s.revisions.tag(rs))
		writeJSON(w, rs)
	})
	mux.HandleFunc("PUT /api/v1/rules", s.putRules)
	mux.HandleFunc("POST /api/v1/rules/test", s.testRules)
	mux.HandleFunc("POST /api/v1/rules/summary", s.ruleSummary)
	mux.HandleFunc("POST /api/v1/rules/suggest", s.suggestRule)
	mux.HandleFunc("POST /api/v1/rules/preview", s.previewRule)
	mux.HandleFunc("POST /api/v1/rules/backtest", s.backtestRules)
	mux.HandleFunc("GET /api/v1/sources", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Store.Sources(time.Now()))
	})
	mux.HandleFunc("PUT /api/v1/sources", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Source       string `json:"source"`
			ThresholdMin int    `json:"threshold_min"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := s.Store.SetSourceThreshold(req.Source, req.ThresholdMin); err != nil {
			httpErr(w, err.Error())
			return
		}
		writeJSON(w, s.Store.Sources(time.Now()))
	})
	mux.HandleFunc("GET /api/v1/rules/templates", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, settings.Templates()) })
	mux.HandleFunc("GET /api/v1/rules/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Store.RuleHealthFor(s.Settings.Get().Rules, time.Now()))
	})
	mux.HandleFunc("GET /api/v1/notify", func(w http.ResponseWriter, r *http.Request) {
		ts := s.Settings.Get().Notify
		w.Header().Set("ETag", s.revisions.tag(ts))
		writeJSON(w, notifyView(ts))
	})
	mux.HandleFunc("GET /api/v1/notify/types", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"groups": notify.Groups(), "types": notify.Types()})
	})
	// The same catalogue as a script the console page loads before app.js, so the
	// add-channel dialog always has every type and its fields on first click,
	// without waiting on (or failing with) a separate API request.
	mux.HandleFunc("GET /notify-types.js", func(w http.ResponseWriter, r *http.Request) {
		b, err := json.Marshal(map[string]any{"groups": notify.Groups(), "types": notify.Types()})
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, "internal", "cannot build the channel type catalog")
			return
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(append([]byte("window.NTYPES_CATALOG="), append(b, ';')...))
	})
	mux.HandleFunc("PUT /api/v1/notify", s.putNotify)
	mux.HandleFunc("POST /api/v1/notify/test", s.testNotify)
	mux.HandleFunc("GET /api/v1/logs", s.queryLogs)
	mux.HandleFunc("GET /api/v1/alerts/history", s.queryAlerts)
	mux.HandleFunc("GET /api/v1/stream", s.stream)
	mux.HandleFunc("GET /api/v1/catalog", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"groups": syslog.EventGroups, "events": syslog.Catalog, "ops": rules.Ops})
	})
	mux.HandleFunc("GET /api/v1/kb", s.queryKB)
	mux.HandleFunc("GET /api/v1/kb/explain", s.explainKB)
	s.registerOps(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		rep := s.Health()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(rep.HTTPStatus())
		_ = json.NewEncoder(w).Encode(rep) // only fails when the client has gone away
	})
	mux.HandleFunc("GET /api/v1/archive", func(w http.ResponseWriter, r *http.Request) {
		if s.Archive == nil {
			jsonErr(w, http.StatusNotFound, ErrNotFound, "log archiving is not enabled")
			return
		}
		writeJSON(w, struct {
			archive.Stats
			RetentionDays int `json:"db_retention_days"` // database retention days (the range queryable in the web UI); 0 means no cleanup
		}{s.Archive.Stats(), s.Store.Retention()})
	})
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Health()) })
	mux.HandleFunc("GET /api/v1/notify/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, notify.Default.Statuses()) })
	mux.HandleFunc("GET /api/v1/notify/digest", s.getDigest)
	mux.HandleFunc("PUT /api/v1/notify/digest", s.putDigest)
	mux.HandleFunc("GET /api/v1/notify/log", s.listPushes)
	mux.HandleFunc("GET /api/v1/notify/log/alerts", s.pushAlerts)
	mux.HandleFunc("GET /api/v1/notify/log/{id}", s.getPush)
	mux.HandleFunc("POST /api/v1/notify/resend", s.resendPush)
	mux.HandleFunc("POST /api/v1/login", s.login)
	mux.HandleFunc("POST /api/v1/logout", s.logout)
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.me(sessionOf(r))) })
	mux.HandleFunc("POST /api/v1/password", s.changePassword)
	for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(m+" /api/v1/users", s.users)
	}
	mux.HandleFunc("GET /api/v1/openapi.json", s.openapi)
	mux.HandleFunc("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Audit.Recent(1000)) })
	mux.HandleFunc("GET /api/v1/audit/verify", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Audit.Verify()) })
	mux.HandleFunc("GET /api/v1/inputs", s.inputsAPI)
	mux.HandleFunc("GET /api/v1/syslog-addr", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"saved": s.Settings.Get().SyslogAddr})
	})
	mux.HandleFunc("PUT /api/v1/syslog-addr", func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			Addr string `json:"addr"`
		}
		if !decode(w, r, &v) {
			return
		}
		if err := s.Settings.SetSyslogAddr(v.Addr); err != nil {
			httpErr(w, err.Error())
			return
		}
		writeJSON(w, map[string]string{"saved": s.Settings.Get().SyslogAddr})
	})
	mux.HandleFunc("GET /api/v1/syslog-tls", func(w http.ResponseWriter, r *http.Request) {
		v := settings.SyslogTLS{}
		if s.Settings.Get().SyslogTLS != nil {
			v = *s.Settings.Get().SyslogTLS
		}
		writeJSON(w, v)
	})
	mux.HandleFunc("PUT /api/v1/syslog-tls", func(w http.ResponseWriter, r *http.Request) {
		var v settings.SyslogTLS
		if !decode(w, r, &v) {
			return
		}
		if err := s.Settings.SetSyslogTLS(v); err != nil {
			httpErr(w, err.Error())
			return
		}
		writeJSON(w, s.Settings.Get().SyslogTLS)
	})
	mux.HandleFunc("GET /api/v1/file-watch", func(w http.ResponseWriter, r *http.Request) {
		fw := settings.FileWatch{}
		if p := s.Settings.Get().FileWatch; p != nil {
			fw = *p
		}
		resp := syslog.FileWatchStatus{Enabled: fw.Enabled, Patterns: fw.Paths}
		if s.FileTailer != nil {
			st := s.FileTailer.Status()
			resp.Oversized = st.Oversized
			resp.Files = st.Files
			resp.Lines = st.Lines
			resp.LastRead = st.LastRead
			resp.LastError = st.LastError
		}
		writeJSON(w, resp)
	})
	mux.HandleFunc("PUT /api/v1/file-watch", func(w http.ResponseWriter, r *http.Request) {
		var v settings.FileWatch
		if !decode(w, r, &v) {
			return
		}
		if err := s.Settings.SetFileWatch(v); err != nil {
			httpErr(w, err.Error())
			return
		}
		fw := settings.FileWatch{}
		if p := s.Settings.Get().FileWatch; p != nil {
			fw = *p
		}
		if s.FileTailer != nil {
			s.FileTailer.Reload(fw.Enabled, fw.Paths)
		}
		resp := syslog.FileWatchStatus{Enabled: fw.Enabled, Patterns: fw.Paths}
		if s.FileTailer != nil {
			st := s.FileTailer.Status()
			resp.Oversized = st.Oversized
			resp.Files = st.Files
			resp.Lines = st.Lines
			resp.LastRead = st.LastRead
			resp.LastError = st.LastError
		}
		writeJSON(w, resp)
	})
	mux.HandleFunc("GET /api/v1/unrecognized", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Pipeline.Unknown.List()) })
	mux.HandleFunc("DELETE /api/v1/unrecognized", func(w http.ResponseWriter, r *http.Request) {
		s.Pipeline.Unknown.Reset()
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/web-tls", s.getWebTLS)
	mux.HandleFunc("PUT /api/v1/web-tls", s.putWebTLS)
	mux.HandleFunc("GET /api/v1/web-tls/cert", s.downloadWebTLSCert)
	mux.HandleFunc("GET /api/v1/portmon", s.getPortMon)
	mux.HandleFunc("PUT /api/v1/portmon", s.putPortMon)
	mux.HandleFunc("POST /api/v1/portmon/discover", s.discoverPortMon)
	mux.HandleFunc("GET /api/v1/backup", s.backup)
	mux.HandleFunc("POST /api/v1/restore", s.restore)
	return recoverer(s.protect(mux))
}

const maxBody = 1 << 20

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return decodeUpTo(w, r, v, maxBody) }

func decodeUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		jsonErr(w, http.StatusBadRequest, ErrInvalidJSON, "malformed request: "+err.Error())
		return false
	}
	return true
}

// httpErr returns 400: the request content is invalid (validation failure, etc.).
func httpErr(w http.ResponseWriter, msg string) {
	jsonErr(w, http.StatusBadRequest, ErrValidation, msg)
}

// putRules replaces the whole rule list: validate -> write to disk -> hot-load into the engine.
// Nothing changes in the running engine when the list cannot be saved.
func (s *Server) putRules(w http.ResponseWriter, r *http.Request) {
	var rs []rules.Rule
	if !decode(w, r, &rs) {
		return
	}
	if err := rules.Validate(rs); err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := rules.CheckInput(rs); err != nil {
		httpErr(w, err.Error())
		return
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	if !s.revisions.current(w, r, s.Settings.Get().Rules) {
		return
	}
	if err := s.Settings.SetRules(rs); err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrSaveFailed, "cannot save: "+err.Error())
		return
	}
	if err := s.Engine.Load(rs); err != nil { // Validate above ran the same checks
		httpErr(w, err.Error())
		return
	}
	s.Store.SyncRules(rs, time.Now())
	w.Header().Set("ETag", s.revisions.tag(s.Settings.Get().Rules))
	// Logic warnings (contradiction / always-fires / redundancy, etc.) do not block saving; with no warnings the old array response is kept,
	// with warnings it returns {rules, warnings}, so old clients saving normal rules are unaffected.
	if ws := rules.Warnings(rs); len(ws) > 0 {
		writeJSON(w, map[string]any{"rules": rs, "warnings": ws})
		return
	}
	writeJSON(w, rs)
}

// testRules tests rules against one sample log line (unsaved rules can be tested too).
// It returns the hit rule names (hits, as before) plus the match detail (matches:
// 1-based rule index, matched keywords) the console highlights with.
func (s *Server) testRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Line   string       `json:"line"`
		Source string       `json:"source"`
		Host   string       `json:"host"`
		Rules  []rules.Rule `json:"rules"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Rules == nil {
		req.Rules = s.Settings.Get().Rules
	}
	src := req.Source
	if src == "" {
		src = "127.0.0.1"
	}
	m := syslog.Parse(req.Line, src, time.Now())
	if req.Host != "" {
		m.Host = req.Host
	}
	matches, err := rules.MatchDetails(req.Rules, m)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	if matches == nil {
		matches = []syslog.RuleMatch{}
	}
	hits := make([]string, 0, len(matches))
	for _, x := range matches {
		hits = append(hits, x.Rule)
	}
	var kbHit *kb.Hit
	if lib, err := kb.Default(); err == nil {
		if hit, ok := lib.Match(m.Vendor, m.Module, m.Mnemonic, m.Raw); ok {
			kbHit = &hit
		}
	}
	writeJSON(w, map[string]any{"parsed": m, "hits": hits, "matches": matches, "warnings": rules.Warnings(req.Rules), "kb": kbHit})
}

// ruleSummary puts the editor rule logic into plain words, from the same generator as the template cards, so it cannot drift from the real logic.
func (s *Server) ruleSummary(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule rules.Rule `json:"rule"`
	}
	if !decode(w, r, &req) {
		return
	}
	writeJSON(w, map[string]any{"summary": rules.Summary(req.Rule), "parts": rules.Explain(req.Rule)})
}

// suggestRule splits one log line into tickable candidate conditions for "create rule from this log". Parse only; it reads and writes no data.
func (s *Server) suggestRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Line string `json:"line"`
	}
	if !decode(w, r, &req) {
		return
	}
	line := req.Line
	if strings.TrimSpace(line) == "" {
		httpErr(w, "line must not be empty: provide the raw log")
		return
	}
	m := syslog.Parse(line, "127.0.0.1", time.Now())
	writeJSON(w, rules.Suggest(m))
}

// queryKB searches the built-in vendor knowledge base and returns per-vendor entry counts.
func (s *Server) queryKB(w http.ResponseWriter, r *http.Request) {
	lib, err := kb.Default()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal", "cannot load knowledge base")
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = 0 // missing or invalid: the store applies its default limit
	}
	vendor := r.URL.Query().Get("vendor")
	q := r.URL.Query().Get("q")
	writeJSON(w, map[string]any{
		"vendors": lib.Vendors(),
		"stats":   lib.Stats(),
		"total":   len(lib.Messages),
		"entries": lib.Search(vendor, q, limit),
	})
}

// explainKB parses one raw syslog line and looks up its official vendor KB note, benign flag, and doc URL.
func (s *Server) explainKB(w http.ResponseWriter, r *http.Request) {
	line := r.URL.Query().Get("line")
	if strings.TrimSpace(line) == "" {
		httpErr(w, "line must not be empty: provide the raw log")
		return
	}
	m := syslog.Parse(line, "127.0.0.1", time.Now())
	var kbHit *kb.Hit
	if lib, err := kb.Default(); err == nil {
		if hit, ok := lib.Match(m.Vendor, m.Module, m.Mnemonic, m.Raw); ok {
			kbHit = &hit
		}
	}
	writeJSON(w, map[string]any{"parsed": m, "kb": kbHit})
}

// maskParams swaps credential parameters for placeholders before handing them to the page; the page sending one back unchanged means "no change".
func maskParams(t *notify.Target) {
	for k, v := range t.Params {
		if v != "" && notify.IsSecretParam(t.Type, k) {
			t.Params[k] = maskedSecret
		}
	}
}

// keepParams: for parameters the page sent back as placeholders, reuse the saved value from the same-name, same-type channel,
// or from the only channel of that type (it was renamed); if none is found, clear it -- never save the placeholder as a secret.
func keepParams(t *notify.Target, old []notify.Target) {
	var from map[string]string
	kind := 0
	for _, o := range old {
		if o.Type != t.Type {
			continue
		}
		if o.Name == t.Name {
			from, kind = o.Params, 1
			break
		}
		from = o.Params
		kind++
	}
	for k, v := range t.Params {
		if v != maskedSecret {
			continue
		}
		t.Params[k] = ""
		if kind == 1 {
			t.Params[k] = from[k]
		}
	}
}

// maskedSecret is the placeholder shown on the page instead of the SMTP password; sent back unchanged it means "password unchanged".
const maskedSecret = "********"

// keepSecret: when the page sends back the placeholder, reuse the saved password from the same-name, same-type channel; if none is found, clear it -- never save the placeholder as the password.
func keepSecret(t notify.Target, old []notify.Target) string {
	if t.Type != "smtp" || t.Secret != maskedSecret {
		return t.Secret
	}
	for _, o := range old { // look up by name first
		if o.Type == "smtp" && o.Name == t.Name {
			return o.Secret
		}
	}
	for _, o := range old { // renamed: look up by server and account
		if o.Type == "smtp" && o.Server == t.Server && o.User == t.User && o.User != "" {
			return o.Secret
		}
	}
	return ""
}

// channelView is a channel as the page sees it: credentials masked, delivery status added.
type channelView struct {
	notify.Target
	Status *notify.Status `json:"status,omitempty"`
}

func notifyView(ts []notify.Target) []channelView {
	st := map[string]notify.Status{}
	for _, x := range notify.Default.Statuses() {
		st[x.Key] = x
	}
	out := make([]channelView, 0, len(ts))
	for _, t := range ts {
		v := channelView{Target: t}
		if x, ok := st[notify.Key(t)]; ok { // before masking: the key is derived from the target as saved
			v.Status = &x
		}
		if t.Type == "smtp" && t.Secret != "" {
			v.Secret = maskedSecret // the SMTP password is never sent back to the page
		}
		maskParams(&v.Target)
		out = append(out, v)
	}
	return out
}

func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	var ts []notify.Target
	if !decode(w, r, &ts) {
		return
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	old := s.Settings.Get().Notify
	if !s.revisions.current(w, r, old) {
		return
	}
	for i := range ts {
		ts[i].Secret = keepSecret(ts[i], old)
		keepParams(&ts[i], old)
	}
	if err := notify.Validate(ts); err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := s.Settings.SetNotify(ts); err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrSaveFailed, "cannot save: "+err.Error())
		return
	}
	saved := s.Settings.Get().Notify // a copy: masking must not reach the saved list
	w.Header().Set("ETag", s.revisions.tag(saved))
	writeJSON(w, notifyView(saved))
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	var t notify.Target
	if !decode(w, r, &t) {
		return
	}
	old := s.Settings.Get().Notify
	t.Secret = keepSecret(t, old)
	keepParams(&t, old)
	if err := notify.Validate([]notify.Target{t}); err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := notify.SendTest(t); err != nil {
		jsonErr(w, http.StatusBadGateway, ErrUpstream, "delivery failed: "+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// stream pushes live logs over Server-Sent Events.
// streamTick is how often an open live view is told that the connection is alive, and its login checked.
var streamTick = 20 * time.Second

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		jsonErr(w, http.StatusInternalServerError, ErrInternal, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	c, cancel := s.Store.Subscribe()
	defer cancel()
	done := s.sessionDone(r)
	tick := time.NewTicker(streamTick)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-done:
			return
		case m := <-c:
			if !s.stillSignedIn(r) {
				return
			}
			b, _ := json.Marshal(m) // live log messages are plain structs that always marshal
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-tick.C:
			if !s.stillSignedIn(r) {
				return // signed out, expired, disabled or without the right: the login is checked only when a request begins
			}
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v) // only fails when the client has gone away
}
