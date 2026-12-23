package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/archive"
	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

const adminPass = "Root-Bell-2026x"

type env struct {
	t    *testing.T
	srv  *httptest.Server
	aud  *audit.Log
	usr  *auth.Store
	cfg  *settings.Store
	st   *store.Store
	dir  string
	mu   sync.Mutex
	got  []syslog.Message // logs processed by the ingestion pipeline
	pipe *syslog.Pipeline
	arch *archive.Writer
	s    *Server
}

func newEnv(t *testing.T) *env {
	dir := t.TempDir()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aud.Close() })
	usr, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usr.Bootstrap("admin", adminPass); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := &env{t: t, aud: aud, usr: usr, cfg: cfg, st: st, dir: dir}
	pipe := syslog.NewPipeline(func(m syslog.Message) { e.mu.Lock(); e.got = append(e.got, m); e.mu.Unlock() })
	e.pipe = pipe
	arch, err := archive.Open(dir, archive.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { arch.Close() })
	e.arch = arch
	s := &Server{Archive: arch, Pipeline: pipe, Inputs: &Inputs{}, Store: st, Engine: rules.NewEngine(), Settings: cfg, Ctx: ctx, Auth: usr, Audit: aud, AuditOK: true}
	e.s = s
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

type client struct {
	e    *env
	c    *http.Client
	csrf string
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) do(method, path, body string) (int, map[string]any) {
	c.e.t.Helper()
	req, _ := http.NewRequest(method, c.e.srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var v any
	json.NewDecoder(resp.Body).Decode(&v)
	m, _ := v.(map[string]any)
	return resp.StatusCode, m
}

func (c *client) login(user, pass string) (int, map[string]any) {
	code, m := c.do("POST", "/api/v1/login", `{"user":"`+user+`","password":"`+pass+`"}`)
	if code == 200 {
		c.csrf, _ = m["csrf"].(string)
	}
	return code, m
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func TestAuthFlow(t *testing.T) {
	e := newEnv(t)
	anon := e.client()
	if code, m := anon.do("GET", "/api/v1/rules", ""); code != 401 || errCode(m) != ErrNotLoggedIn {
		t.Fatalf("logged out should get 401 not_logged_in: %d %v", code, m)
	}
	if code, _ := anon.do("GET", "/", ""); code != http.StatusFound {
		t.Fatalf("logged-out page access should redirect to the login page: %d", code)
	}
	if code, m := anon.login("admin", "wrong"); code != 401 || errCode(m) != ErrLoginFailed {
		t.Fatalf("wrong password: %d %v", code, m)
	}
	adm := e.client()
	if code, m := adm.login("admin", adminPass); code != 200 || m["role"] != "admin" {
		t.Fatalf("login failed: %d %v", code, m)
	}
	if code, _ := adm.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("should be able to read after login: %d", code)
	}
	// A mutating request without a CSRF token is rejected
	tok := adm.csrf
	adm.csrf = ""
	if code, m := adm.do("PUT", "/api/v1/rules", `[]`); code != 403 || errCode(m) != ErrCSRF {
		t.Fatalf("missing CSRF should be rejected: %d %v", code, m)
	}
	adm.csrf = tok
	// Create a read-only account; first login must change the password
	if code, m := adm.do("POST", "/api/v1/users", `{"name":"bob","role":"viewer","password":"Viewer-Pass-2026"}`); code != 200 {
		t.Fatalf("create account: %d %v", code, m)
	}
	bob := e.client()
	bob.login("bob", "Viewer-Pass-2026")
	if code, m := bob.do("GET", "/api/v1/rules", ""); code != 403 || errCode(m) != ErrMustChangePass {
		t.Fatalf("should have to change the password first: %d %v", code, m)
	}
	if code, m := bob.do("POST", "/api/v1/password", `{"old_password":"Viewer-Pass-2026","new_password":"Viewer-New-2026x"}`); code != 200 {
		t.Fatalf("change password: %d %v", code, m)
	}
	if code, _ := bob.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("read-only account should be able to read: %d", code)
	}
	if code, m := bob.do("PUT", "/api/v1/rules", `[]`); code != 403 || errCode(m) != ErrPermission {
		t.Fatalf("read-only account must not modify: %d %v", code, m)
	}
	if code, _ := bob.do("GET", "/api/v1/notify", ""); code != 403 {
		t.Fatalf("read-only account must not see notification channels (they hold tokens): %d", code)
	}
	// The session is invalid after logout
	adm.do("POST", "/api/v1/logout", "{}")
	if code, _ := adm.do("GET", "/api/v1/rules", ""); code != 401 {
		t.Fatalf("should be invalid after logout: %d", code)
	}
	// The audit log records login failures, privilege violations, and settings changes, with an intact hash chain
	var acts []string
	for _, a := range e.aud.Recent(0) {
		acts = append(acts, a.Action+"/"+a.Result)
	}
	all := strings.Join(acts, ",")
	for _, want := range []string{"sign in/fail", "sign in/ok", "create account/ok", "access denied/fail", "change own password/ok"} {
		if !strings.Contains(all, want) {
			t.Errorf("audit log is missing %s: %s", want, all)
		}
	}
	if r := e.aud.Verify(); !r.OK {
		t.Fatal(r.Message)
	}
}

func TestAuditRedactsSecrets(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	adm.login("admin", adminPass)
	adm.do("PUT", "/api/v1/notify", `[{"enabled":true,"name":"dd","type":"dingtalk","url":"https://oapi.dingtalk.com/robot/send?access_token=TOPSECRET","secret":"SECxyz"}]`)
	for _, a := range e.aud.Recent(0) {
		for _, bad := range []string{"TOPSECRET", "SECxyz"} {
			if strings.Contains(a.Detail, bad) {
				t.Fatalf("audit detail leaks sensitive information %q: %s", bad, a.Detail)
			}
		}
	}
}

func TestErrorsAreJSON(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	adm.login("admin", adminPass)
	if code, m := adm.do("DELETE", "/api/v1/rules", ""); code != 405 || errCode(m) != ErrMethod {
		t.Fatalf("wrong method should get 405 JSON: %d %v", code, m)
	}
	if code, m := adm.do("GET", "/api/v1/nope", ""); code != 404 || errCode(m) != ErrNotFound {
		t.Fatalf("nonexistent endpoint should get 404 JSON: %d %v", code, m)
	}
	if code, m := adm.do("PUT", "/api/v1/rules", `{bad json`); code != 400 || errCode(m) != ErrInvalidJSON {
		t.Fatalf("bad JSON: %d %v", code, m)
	}
	if code, m := adm.do("PUT", "/api/v1/rules", `[{"name":"x","match":"("}]`); code != 400 || errCode(m) != ErrValidation {
		t.Fatalf("validation failure: %d %v", code, m)
	}
}

func TestLockout(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	var code int
	var m map[string]any
	for i := 0; i < auth.MaxFails; i++ {
		code, m = c.login("admin", "bad")
	}
	if code != 429 || errCode(m) != ErrAccountLocked {
		t.Fatalf("repeated failures should lock: %d %v", code, m)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.srv.URL + "/login.html")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing security header %s", h)
		}
	}
}

func TestRedact(t *testing.T) {
	got := auditDetail([]byte(`{"a":[{"auth_pass":"x1","priv_pass":"x2","url":"https://h/p?t=x3","name":"ok"}]}`))
	for _, bad := range []string{"x1", "x2", "x3"} {
		if strings.Contains(got, bad) {
			t.Fatalf("not redacted: %s", got)
		}
	}
	if !strings.Contains(got, `"name":"ok"`) {
		t.Fatalf("ordinary fields should be kept: %s", got)
	}
}

func TestHealthz(t *testing.T) {
	e := newEnv(t)
	anon := e.client()
	code, m := anon.do("GET", "/healthz", "")
	// No syslog listener is started in the test, so the health check should judge it unavailable
	if code != 503 || m["status"] != "fail" {
		t.Fatalf("listener not started should be 503 fail: %d %v", code, m)
	}
	if b, _ := json.Marshal(m); strings.Contains(string(b), "password") {
		t.Fatal("health check must not contain sensitive information")
	}

}

// getJSON reads an endpoint that returns an array.
func (c *client) getJSON(path string, v any) {
	c.e.t.Helper()
	resp, err := c.c.Get(c.e.srv.URL + path)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(v)
}

func alertFor(host string) rules.Alert {
	return rules.Alert{Time: time.Now(), Rule: "Port down", Key: host + " Gi1/0/7", Host: host, Level: "error", Text: host + " Gi1/0/7 down"}
}

func TestRememberCookie(t *testing.T) {
	e := newEnv(t)
	for _, secure := range []bool{false, true} {
		e.s.TLS = secure
		req := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"user":"admin","password":"`+adminPass+`","remember":true}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		e.s.login(w, req)
		cookies := w.Result().Cookies()
		want := 12 * 3600
		if secure {
			want = 7 * 24 * 3600
		}
		if w.Code != 200 || len(cookies) != 1 || cookies[0].MaxAge != want || cookies[0].Secure != secure || !cookies[0].HttpOnly {
			t.Fatalf("incorrect cookie for TLS=%v, status %d", secure, w.Code)
		}
	}
}
