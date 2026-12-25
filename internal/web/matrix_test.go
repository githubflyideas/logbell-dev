package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/auth"
)

// userClient returns a client logged in as a fresh user with the given role.
func (e *env) userClient(role string) *client {
	e.t.Helper()
	name := "u-" + role
	first, final := "Initial-Pass-"+role+"-1", "Settled-Pass-"+role+"-2"
	if err := e.usr.Create(name, role, first); err != nil {
		e.t.Fatal(err)
	}
	if err := e.usr.ChangePassword(name, first, final); err != nil {
		e.t.Fatal(err)
	}
	c := e.client()
	if code, m := c.login(name, final); code != 200 {
		e.t.Fatalf("login %s: %d %v", role, code, m)
	}
	return c
}

type call struct {
	method, path, body string
	min                string // least role allowed
}

// Every API route with the least role that may call it. A viewer must never get through to a write, nor an operator to an admin route.
var routes = []call{
	{"GET", "/api/v1/stats", "", auth.Viewer},
	{"GET", "/api/v1/alerts", "", auth.Viewer},
	{"GET", "/api/v1/rules", "", auth.Viewer},
	{"GET", "/api/v1/logs", "", auth.Viewer},
	{"GET", "/api/v1/alerts/history", "", auth.Viewer},
	{"GET", "/api/v1/catalog", "", auth.Viewer},
	{"GET", "/api/v1/kb", "", auth.Viewer},
	{"GET", "/api/v1/kb/explain?line=x", "", auth.Viewer},
	{"GET", "/api/v1/health", "", auth.Viewer},
	{"GET", "/api/v1/me", "", auth.Viewer},
	{"GET", "/api/v1/inputs", "", auth.Viewer},
	{"GET", "/api/v1/syslog-addr", "", auth.Viewer},
	{"GET", "/api/v1/syslog-tls", "", auth.Viewer},
	{"GET", "/api/v1/file-watch", "", auth.Viewer},
	{"GET", "/api/v1/unrecognized", "", auth.Viewer},
	{"GET", "/api/v1/notify/status", "", auth.Admin},
	{"GET", "/api/v1/notify", "", auth.Admin},
	{"GET", "/api/v1/notify/log", "", auth.Admin},
	{"GET", "/api/v1/notify/log/alerts?push=1", "", auth.Admin},
	{"POST", "/api/v1/notify/resend", `{"id":1}`, auth.Admin},
	{"GET", "/api/v1/users", "", auth.Admin},
	{"GET", "/api/v1/audit", "", auth.Admin},
	{"GET", "/api/v1/audit/verify", "", auth.Admin},
	{"GET", "/api/v1/backup", "", auth.Admin},
	{"PUT", "/api/v1/rules", `[]`, auth.Operator},
	{"POST", "/api/v1/rules/test", `{"line":"x"}`, auth.Viewer},
	{"POST", "/api/v1/rules/summary", `{"rule":{"name":"x","events":["port_down"]}}`, auth.Operator},
	{"POST", "/api/v1/rules/suggest", `{"line":"x"}`, auth.Operator},
	{"POST", "/api/v1/rules/preview", `{"rule":{"events":["port_down"]}}`, auth.Operator},
	{"DELETE", "/api/v1/unrecognized", "", auth.Operator},
	{"GET", "/api/v1/handling", "", auth.Viewer},
	{"POST", "/api/v1/alerts/ack", `{"rule":"r","key":"k"}`, auth.Operator},
	{"DELETE", "/api/v1/alerts/ack?rule=r&key=k", "", auth.Operator},
	{"POST", "/api/v1/mutes", `{"all":true,"ends_at":"2999-01-01T00:00:00Z"}`, auth.Operator},
	{"DELETE", "/api/v1/mutes?id=1", "", auth.Operator},
	{"PUT", "/api/v1/notify", `[]`, auth.Admin},
	{"POST", "/api/v1/notify/test", `{}`, auth.Admin},
	{"PUT", "/api/v1/syslog-addr", `{"addr":""}`, auth.Admin},
	{"PUT", "/api/v1/syslog-tls", `{}`, auth.Admin},
	{"PUT", "/api/v1/file-watch", `{"enabled":false,"paths":[]}`, auth.Admin},
	{"GET", "/api/v1/web-tls", "", auth.Admin},
	{"PUT", "/api/v1/web-tls", `{"mode":"bogus"}`, auth.Admin},
	{"GET", "/api/v1/web-tls/cert", "", auth.Admin},
	{"POST", "/api/v1/users", `{}`, auth.Admin},
	{"PUT", "/api/v1/users", `{}`, auth.Admin},
	{"DELETE", "/api/v1/users?name=nobody", "", auth.Admin},
	{"POST", "/api/v1/restore", `{}`, auth.Admin},
}

func TestRoleMatrix(t *testing.T) {
	e := newEnv(t)
	clients := map[string]*client{auth.Viewer: e.userClient(auth.Viewer), auth.Operator: e.userClient(auth.Operator)}
	adm := e.client()
	adm.login("admin", adminPass)
	clients[auth.Admin] = adm
	rank := map[string]int{auth.Viewer: 1, auth.Operator: 2, auth.Admin: 3}
	for _, rt := range routes {
		for role, c := range clients {
			code, m := c.do(rt.method, rt.path, rt.body)
			allowed := rank[role] >= rank[rt.min]
			switch {
			case !allowed && (code != 403 || errCode(m) != ErrPermission):
				t.Errorf("%s %s as %s: got %d %v, want 403 permission_denied", rt.method, rt.path, role, code, errCode(m))
			case allowed && (code == 401 || code == 403):
				t.Errorf("%s %s as %s: refused with %d %v but the role is enough", rt.method, rt.path, role, code, errCode(m))
			}
		}
	}
}

func TestNoSessionNoAPI(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	for _, rt := range routes {
		code, m := c.do(rt.method, rt.path, rt.body)
		if code != 401 || errCode(m) != ErrNotLoggedIn {
			t.Errorf("%s %s without login: %d %v", rt.method, rt.path, code, errCode(m))
		}
	}
	// pages redirect to the login page, they do not return JSON
	req, _ := http.NewRequest("GET", e.srv.URL+"/", nil)
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login.html" {
		t.Fatalf("root without session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// the login assets and health probe need no session
	for _, p := range []string{"/login.html", "/login.js", "/login.css", "/i18n.js", "/healthz"} {
		resp, err := http.Get(e.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 503 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestCSRFRequiredOnWrites(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	good := c.csrf
	for _, tok := range []string{"", "wrong", good + "x"} {
		c.csrf = tok
		code, m := c.do("PUT", "/api/v1/rules", `[]`)
		if code != 403 || errCode(m) != ErrCSRF {
			t.Errorf("token %q: %d %v", tok, code, errCode(m))
		}
	}
	c.csrf = good
	if code, _ := c.do("PUT", "/api/v1/rules", `[]`); code != 200 {
		t.Fatalf("with token: %d", code)
	}
	// reads never need it
	c.csrf = ""
	if code, _ := c.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("GET without token: %d", code)
	}
}

func TestMustChangePasswordBlocksTheAPI(t *testing.T) {
	e := newEnv(t)
	if err := e.usr.Create("newbie", auth.Admin, "Initial-Pass-new-1"); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	if code, _ := c.login("newbie", "Initial-Pass-new-1"); code != 200 {
		t.Fatal("login")
	}
	for _, p := range []string{"/api/v1/rules", "/api/v1/stats", "/api/v1/users"} {
		if code, m := c.do("GET", p, ""); code != 403 || errCode(m) != ErrMustChangePass {
			t.Errorf("%s: %d %v", p, code, errCode(m))
		}
	}
	if code, m := c.do("GET", "/api/v1/me", ""); code != 200 || m["must_change"] != true {
		t.Fatalf("me: %d %v", code, m)
	}
	body := `{"old_password":"Initial-Pass-new-1","new_password":"Settled-Pass-new-2"}`
	if code, m := c.do("POST", "/api/v1/password", body); code != 200 {
		t.Fatalf("change: %d %v", code, m)
	}
	if code, _ := c.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatal("still blocked after the change")
	}
	// wrong old password and weak new password are validation errors, not server errors
	for _, b := range []string{`{"old_password":"nope","new_password":"Another-Pass-77"}`, `{"old_password":"Settled-Pass-new-2","new_password":"weak"}`,
		`{"old_password":"Settled-Pass-new-2","new_password":"Settled-Pass-new-2"}`} {
		if code, m := c.do("POST", "/api/v1/password", b); code != 400 || errCode(m) != ErrValidation {
			t.Errorf("%s: %d %v", b, code, errCode(m))
		}
	}
}

func TestPutRulesRoundTrip(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	rules := `[{"enabled":true,"name":"Port fault","events":["port_down"],"severity":"critical","count":2,"window":"3m"}]`
	code, m := c.do("PUT", "/api/v1/rules", rules)
	if code != 200 {
		t.Fatalf("put: %d %v", code, m)
	}
	var got []map[string]any
	c.getJSON("/api/v1/rules", &got)
	if len(got) != 1 || got[0]["name"] != "Port fault" || got[0]["count"] != float64(2) || got[0]["window"] != "3m0s" && got[0]["window"] != "3m" {
		t.Fatalf("stored rules: %v", got)
	}
	// persisted to disk, not just memory
	if r := e.cfg.Get().Rules; len(r) != 1 || r[0].Name != "Port fault" {
		t.Fatalf("settings: %+v", r)
	}
	bad := map[string]string{
		"not json":      `{`,
		"not a list":    `{"name":"x"}`,
		"no name":       `[{"match":"x"}]`,
		"bad regex":     `[{"name":"a","match":"("}]`,
		"unknown event": `[{"name":"a","events":["nope"]}]`,
		"duplicate":     `[{"name":"a","match":"x"},{"name":"a","match":"y"}]`,
		"no condition":  `[{"name":"a"}]`,
		"bad window":    `[{"name":"a","match":"x","window":"soon"}]`,
	}
	for name, b := range bad {
		code, m := c.do("PUT", "/api/v1/rules", b)
		want := ErrValidation
		if name == "not json" || name == "not a list" || name == "bad window" {
			want = ErrInvalidJSON
		}
		if code != 400 || errCode(m) != want {
			t.Errorf("%s: %d %v want 400 %s", name, code, errCode(m), want)
		}
	}
	// a rejected save leaves the stored rules alone
	if r := e.cfg.Get().Rules; len(r) != 1 || r[0].Name != "Port fault" {
		t.Fatalf("a rejected PUT changed the rules: %+v", r)
	}
}

func TestRulesTestEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	line := "<187>Dec  5 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"
	for _, tc := range []struct {
		name, rules string
		hits        int
	}{
		{"by event", `[{"name":"a","events":["port_down"]}]`, 1},
		{"by text", `[{"name":"a","match":"Gi1/0/1"}]`, 1},
		{"miss", `[{"name":"a","match":"nothing like this"}]`, 0},
		{"two rules", `[{"name":"a","events":["port_down"]},{"name":"b","match":"sw1"}]`, 2},
		{"disabled rules are still testable", `[{"enabled":false,"name":"a","match":"sw1"}]`, 1},
	} {
		body := fmt.Sprintf(`{"line":%q,"rules":%s}`, line, tc.rules)
		code, m := c.do("POST", "/api/v1/rules/test", body)
		hits, _ := m["hits"].([]any)
		if code != 200 || len(hits) != tc.hits {
			t.Errorf("%s: %d hits=%v", tc.name, code, m["hits"])
		}
		parsed, _ := m["parsed"].(map[string]any)
		if parsed["host"] != "sw1" {
			t.Errorf("%s: parsed %v", tc.name, parsed)
		}
	}
	if code, m := c.do("POST", "/api/v1/rules/test", `{`); code != 400 || errCode(m) != ErrInvalidJSON {
		t.Errorf("bad json: %d %v", code, errCode(m))
	}
}

func TestNotifyValidation(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for name, b := range map[string]string{
		"unknown type":   `[{"name":"x","type":"fax","enabled":true}]`,
		"not a list":     `{}`,
		"webhook no url": `[{"name":"x","type":"webhook","enabled":true}]`,
	} {
		if code, m := c.do("PUT", "/api/v1/notify", b); code != 400 {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
	if code, m := c.do("PUT", "/api/v1/notify", `[]`); code != 200 {
		t.Fatalf("empty list: %d %v", code, m)
	}
	// SendTest must reach the target: an unreachable one is a 502 with a stable code
	body := `{"name":"x","type":"webhook","enabled":true,"url":"http://127.0.0.1:1/hook"}`
	if code, m := c.do("POST", "/api/v1/notify/test", body); code != 502 && code != 400 {
		t.Errorf("unreachable target: %d %v", code, m)
	}
}

func TestUsersAPIValidation(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for name, b := range map[string]string{
		"no name":    `{"role":"viewer","password":"Whatever-2026-pass"}`,
		"weak":       `{"name":"bob","role":"viewer","password":"short"}`,
		"role":       `{"name":"bob","role":"god","password":"Whatever-2026-pass"}`,
		"name chars": `{"name":"b ob","role":"viewer","password":"Whatever-2026-pass"}`,
		"not json":   `{`,
	} {
		if code, _ := c.do("POST", "/api/v1/users", b); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := c.do("POST", "/api/v1/users", `{"name":"bob","role":"viewer","password":"Whatever-2026-pass"}`); code != 200 {
		t.Fatal("create")
	}
	if code, _ := c.do("POST", "/api/v1/users", `{"name":"bob","role":"viewer","password":"Whatever-2026-pass"}`); code != 400 {
		t.Fatal("duplicate name")
	}
	var list struct {
		Users []map[string]any `json:"users"`
		Roles map[string]string
	}
	c.getJSON("/api/v1/users", &list)
	if len(list.Users) != 2 || len(list.Roles) != 3 {
		t.Fatalf("list: %+v", list)
	}
	for _, u := range list.Users {
		if _, ok := u["hash"]; ok || u["Hash"] != nil {
			t.Fatalf("password hash leaked: %v", u)
		}
	}
	if code, _ := c.do("PUT", "/api/v1/users", `{"name":"ghost","role":"viewer"}`); code != 400 {
		t.Fatal("update unknown user")
	}
	if code, _ := c.do("DELETE", "/api/v1/users?name=ghost", ""); code != 400 {
		t.Fatal("delete unknown user")
	}
	// an admin disabling someone else ends that person's session
	bob := e.client()
	bob.login("bob", "Whatever-2026-pass")
	if code, _ := c.do("PUT", "/api/v1/users", `{"name":"bob","role":"viewer","disabled":true}`); code != 200 {
		t.Fatal("disable")
	}
	if code, _ := bob.do("GET", "/api/v1/me", ""); code != 401 {
		t.Fatalf("disabled user kept a session: %d", code)
	}
}

func TestLoginErrorsAreUniform(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	a, ma := c.do("POST", "/api/v1/login", `{"user":"admin","password":"wrong"}`)
	b, mb := c.do("POST", "/api/v1/login", `{"user":"ghost","password":"wrong"}`)
	if a != 401 || b != 401 || errCode(ma) != ErrLoginFailed || errCode(mb) != ErrLoginFailed {
		t.Fatalf("unknown user and wrong password must look the same: %d %v / %d %v", a, ma, b, mb)
	}
	if code, m := c.do("POST", "/api/v1/login", `{`); code != 400 || errCode(m) != ErrInvalidJSON {
		t.Fatalf("bad json: %d %v", code, errCode(m))
	}
	if code, _ := c.do("POST", "/api/v1/login", `{}`); code != 401 {
		t.Fatalf("empty credentials: %d", code)
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	if code, _ := c.do("POST", "/api/v1/logout", ""); code != 200 {
		t.Fatal("logout")
	}
	if code, _ := c.do("GET", "/api/v1/me", ""); code != 401 {
		t.Fatalf("session survived logout: %d", code)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	e := newEnv(t)
	body := strings.NewReader(`{"user":"admin","password":"` + adminPass + `"}`)
	req := httptest.NewRequest("POST", "/api/v1/login", body)
	_ = req
	resp, err := http.Post(e.srv.URL+"/api/v1/login", "application/json", strings.NewReader(`{"user":"admin","password":"`+adminPass+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var found bool
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieName {
			found = true
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode && ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" {
				t.Errorf("cookie flags: %+v", ck)
			}
		}
	}
	if !found {
		t.Fatal("no session cookie")
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	big := `[{"name":"a","match":"` + strings.Repeat("x", maxBody+10) + `"}]`
	code, m := c.do("PUT", "/api/v1/rules", big)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d %v, want 413 before the handler runs", code, m)
	}
	if e, _ := m["error"].(map[string]any); e["code"] != ErrTooLarge {
		t.Errorf("error code = %v, want %s", m["error"], ErrTooLarge)
	}
	audited := false
	for _, en := range e.aud.Recent(20) {
		if en.Action == actions["PUT /api/v1/rules"] && en.Result == "fail" {
			audited = true
		}
	}
	if !audited {
		t.Error("the rejected oversized request was not audited")
	}
	if r := e.cfg.Get().Rules; len(r) > 0 && strings.Contains(r[0].Match, "xxxxxxxxxx") {
		t.Fatal("oversized rule was stored")
	}
}

// Endpoints removed in the v2.0.0 slimming must truly not exist, not merely be hidden yet still callable.
func TestRemovedV2RoutesAreGone(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for _, p := range []string{"/api/v1/devices", "/api/v1/traffic-rules", "/api/v1/smart", "/api/v1/links", "/api/v1/asset?q=core1", "/api/v1/report"} {
		if code, _ := c.do("GET", p, ""); code != 404 {
			t.Errorf("GET %s = %d, want 404", p, code)
		}
	}
}
