package web

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// Endpoints removed in the v2.1.0 slimming must truly not exist: API tokens, rule import, /metrics.
// A logged-in admin GET gets 404; write methods hit the API fallback as 405; logged out, the auth middleware answers 401 first.
// All three prove the handlers are gone (if they still existed, the admin would get 200 or a business error).
func TestRemovedRoutesReturn404(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	if code, m := adm.login("admin", adminPass); code != 200 {
		t.Fatalf("login: %d %v", code, m)
	}
	anon := e.client()

	removed := []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/api/v1/tokens", ""},
		{"POST", "/api/v1/tokens", `{"name":"ci","role":"viewer","scope":"read"}`},
		{"DELETE", "/api/v1/tokens?name=ci", ""},
		{"PUT", "/api/v1/tokens", `{}`},
		{"POST", "/api/v1/rules/import", `{"source":"zabbix","content":"x"}`},
		{"POST", "/api/v1/rules/import?apply=1", `{"source":"splunk","content":"x"}`},
		{"GET", "/metrics", ""},
	}
	for _, r := range removed {
		want := http.StatusMethodNotAllowed
		if r.method == "GET" {
			want = http.StatusNotFound
		}
		if code, m := adm.do(r.method, r.path, r.body); code != want {
			t.Errorf("admin %s %s: %d %v, want %d", r.method, r.path, code, m, want)
		}
		if code, m := anon.do(r.method, r.path, r.body); code != http.StatusUnauthorized && code != http.StatusNotFound && code != http.StatusFound {
			t.Errorf("anon %s %s: %d %v, want 401, 404 or login redirect", r.method, r.path, code, m)
		}
	}
}

// Bearer tokens are no longer an auth method: any Authorization header on a protected endpoint still counts as logged out.
func TestBearerTokenNoLongerAuthenticates(t *testing.T) {
	e := newEnv(t)
	for _, header := range []string{
		"Bearer lb_whatever",
		"Bearer admin",
		"Basic YWRtaW46cGFzcw==",
	} {
		req, err := http.NewRequest("GET", e.srv.URL+"/api/v1/rules", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", header)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("Authorization %q: %d, want 401", header, resp.StatusCode)
		}
	}
}

// The OpenAPI document must no longer list removed endpoints, and the console page must no longer have token or import entry points.
func TestRemovedFeaturesAbsentFromDocsAndPage(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	if code, m := adm.login("admin", adminPass); code != 200 {
		t.Fatalf("login: %d %v", code, m)
	}

	_, body, _ := get(t, e.srv.URL+"/api/v1/openapi.json")
	// OpenAPI needs login; when the anonymous request cannot get the body, use the logged-in client raw request instead
	if !strings.Contains(body, "openapi") {
		req, err := http.NewRequest("GET", e.srv.URL+"/api/v1/openapi.json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := adm.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("openapi: %d %s", resp.StatusCode, raw)
		}
		body = string(raw)
	}
	for _, gone := range []string{"/api/v1/tokens", "/api/v1/rules/import", "/metrics"} {
		if strings.Contains(body, gone) {
			t.Errorf("openapi still lists removed route %s", gone)
		}
	}
	if !strings.Contains(body, "/api/v1/rules") {
		t.Error("openapi lost the rules route")
	}

	code, page := adm.rawGet("/")
	if code != 200 {
		t.Fatalf("index: %d", code)
	}
	for _, gone := range []string{
		"API token<", "New token", "tokenTbl",
		"Import rules from", "impText", "previewImport",
		"No logs received yet", "emptyCard",
	} {
		if strings.Contains(page, gone) {
			t.Errorf("index still contains removed UI %q", gone)
		}
	}
	for _, want := range []string{"Common rules", "New rule", "Log sources & silence detection"} {
		if !strings.Contains(page, want) {
			t.Errorf("index missing %q", want)
		}
	}
}

// Common-rule strip rendering and keyword labels live in the front-end script; the old block class names must not remain.
func TestTemplateStripAssets(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	if code, m := adm.login("admin", adminPass); code != 200 {
		t.Fatalf("login: %d %v", code, m)
	}
	_, js := adm.rawGet("/app.js")
	for _, want := range []string{"tpl-row", "tpl-kw", "tplKeywords", "Keywords:"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	_, css := adm.rawGet("/app.css")
	for _, want := range []string{".tpl-list", ".tpl-row", ".tpl-kw"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q", want)
		}
	}
	if strings.Contains(css, ".tpls{") {
		t.Error("app.css still has removed block layout .tpls")
	}
}

// rawGet fetches a page or asset with the logged-in session, returning the raw body.
func (c *client) rawGet(path string) (int, string) {
	c.e.t.Helper()
	req, err := http.NewRequest("GET", c.e.srv.URL+path, nil)
	if err != nil {
		c.e.t.Fatal(err)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}
