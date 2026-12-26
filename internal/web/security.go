package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
)

const cookieName = "logbell_session"

// Security response headers (OWASP-recommended): no framing, no MIME sniffing, restricted resource origins, no Referer.
// The CSP forbids all inline scripts and <style> (pages have no inline event handlers; events are delegated); only element style attributes are allowed, and they cannot run scripts.
func secHeaders(w http.ResponseWriter, tls bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Cache-Control", "no-store")
	if tls {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// need returns the minimum role required for an endpoint; an empty string means no login needed.
func need(r *http.Request) string {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/api/v1/"):
		return "" // old unversioned path: falls straight through to the JSON 404, without demanding login first
	case strings.HasPrefix(p, "/lang/") || p == "/login.html" || p == "/login.js" || p == "/login.css" || p == "/i18n.js" || p == "/api/v1/login" || p == "/favicon.ico" || p == "/logo.svg" || p == "/healthz" || p == "/readyz" || p == "/api/v1/version":
		return ""
	case p == "/api/v1/web-tls" || p == "/api/v1/web-tls/cert":
		return auth.Admin // Web HTTPS settings and certificates
	case ((p == "/api/v1/syslog-addr" || p == "/api/v1/syslog-tls" || p == "/api/v1/file-watch") && r.Method != http.MethodGet) || p == "/api/v1/backup" || p == "/api/v1/restore":
		return auth.Admin // backup/restore contain credentials and account hashes
	case strings.HasPrefix(p, "/api/v1/portmon"):
		return auth.Admin // SNMP community strings and device probing
	case strings.HasPrefix(p, "/api/v1/users") || strings.HasPrefix(p, "/api/v1/audit") || strings.HasPrefix(p, "/api/v1/notify"):
		return auth.Admin // notification channels contain webhook tokens
	case p == "/api/v1/password" || p == "/api/v1/logout" || p == "/api/v1/me" || (p == "/api/v1/rules/test" && r.Method == http.MethodPost): // rule test is read-only; viewers expanding a log need it
		return auth.Viewer // any logged-in user can change their own password and log out
	case strings.HasPrefix(p, "/api/v1/incidents"):
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return auth.Viewer
		}
		return auth.Operator // ack/resolve require operator or admin
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		return auth.Operator
	}
	return auth.Viewer
}

type ctxKey struct{}

func sessionOf(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(ctxKey{}).(*auth.Session)
	return s
}

// stillSignedIn reports whether the session a long request began with is still good. It does not count as activity.
func (s *Server) stillSignedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && s.Auth.Valid(c.Value)
}

// sessionDone returns a channel that closes immediately when the request's session ends.
func (s *Server) sessionDone(r *http.Request) <-chan struct{} {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return s.Auth.SessionDone("")
	}
	return s.Auth.SessionDone(c.Value)
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

var reSecretKey = regexp.MustCompile(`(?i)pass|secret|community|token|key|hash|salt`)

// redact strips sensitive values such as passwords, community strings, and webhook tokens from audit details.
func redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			switch {
			case reSecretKey.MatchString(k):
				if s, ok := val.(string); ok && s != "" {
					x[k] = "***"
				}
			case strings.EqualFold(k, "url"):
				if s, ok := val.(string); ok {
					if u, err := url.Parse(s); err == nil {
						x[k] = u.Scheme + "://" + u.Host + "/***"
					}
				}
			default:
				x[k] = redact(val)
			}
		}
	case []any:
		for i := range x {
			x[i] = redact(x[i])
		}
	}
	return v
}

func auditDetail(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	b, _ := json.Marshal(redact(v)) // v came from json.Unmarshal, so it always marshals back
	if len(b) > 4000 {
		b = append(b[:4000], "…"...)
	}
	return string(b)
}

// Operation names used in the audit log.
var actions = map[string]string{
	"PUT /api/v1/rules": "change log rules", "PUT /api/v1/notify": "change notification channels", "PUT /api/v1/notify/digest": "change alert digest settings", "POST /api/v1/notify/test": "send test notification", "POST /api/v1/notify/resend": "send notification again",
	"POST /api/v1/users": "create account", "PUT /api/v1/users": "change account", "DELETE /api/v1/users": "delete account",
	"POST /api/v1/password": "change own password", "POST /api/v1/rules/test": "test rule", "POST /api/v1/rules/summary": "view rule description", "POST /api/v1/rules/suggest": "suggest conditions from a log",
	"PUT /api/v1/syslog-addr": "change syslog listen address", "PUT /api/v1/web-tls": "change web HTTPS settings", "PUT /api/v1/syslog-tls": "change syslog TLS settings", "PUT /api/v1/file-watch": "change local log file watching", "POST /api/v1/restore": "restore configuration backup", "DELETE /api/v1/unrecognized": "clear unrecognized log statistics",
	"POST /api/v1/incidents/{id}/ack": "acknowledge incident", "POST /api/v1/incidents/{id}/resolve": "resolve incident",
	"POST /api/v1/alerts/ack": "acknowledge alert", "POST /api/v1/alerts/ack/batch": "acknowledge alerts", "DELETE /api/v1/alerts/ack": "cancel alert acknowledgement", "POST /api/v1/mutes": "create maintenance window", "DELETE /api/v1/mutes": "end maintenance window",
	"PUT /api/v1/sources": "change log source settings", "PUT /api/v1/portmon": "change port traffic monitoring", "POST /api/v1/portmon/discover": "discover switch ports over SNMP", "POST /api/v1/rules/backtest": "backtest rule on log history",
}

// asks holds the requests that are a question sent as a POST. The rule window sends them after every change, which would
// bury the audit entries that matter.
var asks = map[string]bool{"/api/v1/rules/preview": true, "/api/v1/rules/summary": true}

// protect is the login, permission, CSRF, and audit middleware.
func (s *Server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secHeaders(w, s.hsts())
		role := need(r)
		if role == "" {
			next.ServeHTTP(w, r)
			return
		}
		c, _ := r.Cookie(cookieName) // the only error is ErrNoCookie, which leaves c nil
		var sess *auth.Session
		if c != nil {
			sess, _ = s.Auth.Session(c.Value)
		}
		if sess == nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				jsonErr(w, http.StatusUnauthorized, ErrNotLoggedIn, "not signed in, or the session has expired")
			} else {
				http.Redirect(w, r, "/login.html", http.StatusFound)
			}
			return
		}
		p := r.URL.Path
		if s.Auth.MustChange(sess.User) && strings.HasPrefix(p, "/api/v1/") && p != "/api/v1/me" && p != "/api/v1/password" && p != "/api/v1/logout" {
			jsonErr(w, http.StatusForbidden, ErrMustChangePass, "change the initial password first")
			return
		}
		if !auth.Allows(sess.Role, role) {
			s.Audit.Add(auditUser(sess), clientIP(r), "access denied", r.Method+" "+p, "fail", "")
			jsonErr(w, http.StatusForbidden, ErrPermission, "permission denied (requires "+auth.Roles[role]+")")
			return
		}
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead
		if mutating && !sameOrigin(r) {
			jsonErr(w, http.StatusForbidden, ErrCSRF, "cross-site request rejected")
			return
		}
		if mutating && r.Header.Get("X-CSRF-Token") != sess.CSRF {
			jsonErr(w, http.StatusForbidden, ErrCSRF, "request verification failed; reload the page")
			return
		}
		r = r.WithContext(contextWith(r, sess))
		if !mutating || asks[p] {
			next.ServeHTTP(w, r)
			return
		}
		act := actions[r.Method+" "+p]
		if act == "" && r.Method == http.MethodPost && strings.HasPrefix(p, "/api/v1/incidents/") {
			switch {
			case strings.HasSuffix(p, "/ack"):
				act = "acknowledge incident"
			case strings.HasSuffix(p, "/resolve"):
				act = "resolve incident"
			}
		}
		if act == "" {
			act = r.Method + " " + p
		}
		limit := int64(maxBody)
		if p == "/api/v1/restore" {
			limit = maxBackup
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			// never hand a truncated body to the handler: it could apply half a change
			status, code, msg := http.StatusBadRequest, ErrInvalidJSON, "cannot read the request"
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				status, code, msg = http.StatusRequestEntityTooLarge, ErrTooLarge, "the request is too large"
			}
			jsonErr(w, status, code, msg)
			s.Audit.Add(auditUser(sess), clientIP(r), act, r.URL.RawQuery, "fail", msg)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		sw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(sw, r)
		res := "ok"
		if sw.code >= 400 {
			res = "fail"
		}
		s.Audit.Add(auditUser(sess), clientIP(r), act, r.URL.RawQuery, res, auditDetail(body))
	})
}

// Error format: {"error": {"code": "machine-readable reason", "message": "human-readable explanation"}}.
// code gives the specific reason (e.g. account_locked, validation_failed), finer than the HTTP status; programs branch on it, and its meaning never changes once published.
const (
	ErrNotLoggedIn    = "not_logged_in"
	ErrLoginFailed    = "login_failed"
	ErrAccountLocked  = "account_locked"
	ErrMustChangePass = "password_change_required"
	ErrPermission     = "permission_denied"
	ErrCSRF           = "csrf_invalid"
	ErrInvalidJSON    = "invalid_json"
	ErrValidation     = "validation_failed"
	ErrSaveFailed     = "save_failed"
	ErrNotFound       = "not_found"
	ErrMethod         = "method_not_allowed"
	ErrInternal       = "internal_error"
	ErrUpstream       = "upstream_failed" // an external operation such as sending a test notification failed
	ErrTooLarge       = "request_too_large"
)

func jsonErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}}) // only fails when the client has gone away
}

// errorWriter rewrites plain-text errors from the standard library (404, 405, etc.) into the unified JSON error form.
type errorWriter struct {
	http.ResponseWriter
	code    int
	swallow bool
}

func (w *errorWriter) WriteHeader(c int) {
	w.code = c
	if c >= 400 && strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		w.swallow = true
		code, msg := ErrInternal, http.StatusText(c)
		switch c {
		case 404:
			code, msg = ErrNotFound, "no such endpoint or page"
		case 405:
			code, msg = ErrMethod, "request method not supported"
		case 413:
			code, msg = ErrValidation, "the request content is too large"
		}
		jsonErr(w.ResponseWriter, c, code, msg)
		return
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *errorWriter) Write(b []byte) (int, error) {
	if w.swallow {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

func (w *errorWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// recoverer is the safety net: an unexpected handler error returns 500, keeps the process alive, and is logged.
func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				log.Printf("internal error %s %s: %v", r.Method, r.URL.Path, v)
				jsonErr(w, http.StatusInternalServerError, ErrInternal, "internal error")
			}
		}()
		next.ServeHTTP(&errorWriter{ResponseWriter: w}, r)
	})
}

// httpsOn reports whether HTTPS is currently in use: the manager wins when present (reflecting hot switches at once), otherwise the static startup value.
func (s *Server) httpsOn() bool {
	if s.WebTLS != nil {
		return s.WebTLS.HTTPS()
	}
	return s.TLS
}

// hsts reports whether to send the HSTS header: only with a real certificate and redirect enabled (see WebTLSManager.HSTS).
func (s *Server) hsts() bool {
	if s.WebTLS != nil {
		return s.WebTLS.HSTS()
	}
	return s.TLS
}

func (s *Server) setCookie(w http.ResponseWriter, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: val, Path: "/", HttpOnly: true, Secure: s.httpsOn(),
		SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		jsonErr(w, http.StatusForbidden, ErrCSRF, "cross-site request rejected")
		return
	}
	var req struct {
		Remember bool   `json:"remember"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	ip := clientIP(r)
	tok, sess, err := s.Auth.LoginWithRemember(req.User, req.Password, ip, req.Remember && s.httpsOn())
	if err != nil {
		s.Audit.Add(req.User, ip, "sign in", "", "fail", err.Error())
		if err == auth.ErrLocked {
			w.Header().Set("Retry-After", strconv.Itoa(int(auth.LockFor/time.Second)))
			jsonErr(w, http.StatusTooManyRequests, ErrAccountLocked, err.Error())
			return
		}
		jsonErr(w, http.StatusUnauthorized, ErrLoginFailed, err.Error())
		return
	}
	s.Audit.Add(sess.User, ip, "sign in", "", "ok", "")
	s.setCookie(w, tok, int(sess.Lifetime()/time.Second))
	writeJSON(w, s.me(sess))
}

// auditUser is the identity recorded in the audit log.
func auditUser(sess *auth.Session) string { return sess.User }

func (s *Server) me(sess *auth.Session) map[string]any {
	return map[string]any{"user": sess.User, "role": sess.Role, "role_name": auth.Roles[sess.Role], "csrf": sess.CSRF,
		"must_change": s.Auth.MustChange(sess.User), "idle_timeout_sec": int(sess.IdleLimit() / time.Second),
		"auth_method": "session"}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, _ := r.Cookie(cookieName); c != nil { // the only error is ErrNoCookie
		s.Auth.Logout(c.Value)
	}
	s.setCookie(w, "", -1)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if !decode(w, r, &req) {
		return
	}
	sess := sessionOf(r)
	if err := s.Auth.ChangePassword(sess.User, req.Old, req.New); err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

type userReq struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Disabled bool   `json:"disabled"`
	Password string `json:"password"`
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	var req userReq
	if r.Method != http.MethodGet && r.Method != http.MethodDelete && !decode(w, r, &req) {
		return
	}
	var err error
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"users": s.Auth.List(), "roles": auth.Roles})
		return
	case http.MethodPost:
		err = s.Auth.Create(req.Name, req.Role, req.Password)
	case http.MethodPut:
		if req.Name == sessionOf(r).User && (req.Disabled || req.Role != auth.Admin) {
			httpErr(w, "you cannot disable yourself or lower your own permissions")
			return
		}
		err = s.Auth.Update(req.Name, req.Role, req.Disabled, req.Password)
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		if name == sessionOf(r).User {
			httpErr(w, "you cannot delete yourself")
			return
		}
		err = s.Auth.Delete(name)
	}
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"users": s.Auth.List(), "roles": auth.Roles})
}

// sameOrigin reports whether a mutating request originates from this site,
// based on Sec-Fetch-Site and Origin when the browser sends them.
func sameOrigin(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		return err == nil && u.Host == r.Host
	}
	return true
}
