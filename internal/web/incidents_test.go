package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
)

func TestIncidentsRBACMatrixAndOpenAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "logbell.db"), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	users, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aud.Close() }() // Windows cannot remove the temp dir while audit.jsonl is open
	cfg, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	if err := users.Create("bob_viewer", auth.Viewer, "ViewerPass#2026!"); err != nil {
		t.Fatal(err)
	}
	if err := users.Create("alice_ops", auth.Operator, "OperPass#2026!!"); err != nil {
		t.Fatal(err)
	}
	if err := users.Create("root_admin", auth.Admin, "AdminPass#2026!"); err != nil {
		t.Fatal(err)
	}
	if err := users.ChangePassword("root_admin", "AdminPass#2026!", "AdminPass#2027!"); err != nil {
		t.Fatal(err)
	}
	adminTok, adminSess, err := users.Login("root_admin", "AdminPass#2027!", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := users.ChangePassword("bob_viewer", "ViewerPass#2026!", "ViewerPass#2027!"); err != nil {
		t.Fatal(err)
	}
	if err := users.ChangePassword("alice_ops", "OperPass#2026!!", "OperPass#2027!!"); err != nil {
		t.Fatal(err)
	}
	viewerTok, viewerSess, err := users.Login("bob_viewer", "ViewerPass#2027!", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	opsTok, opsSess, err := users.Login("alice_ops", "OperPass#2027!!", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Seed one active firing incident.
	al := rules.Alert{
		Time: time.Now().UTC(), Rule: "Port down", Key: "sw1|GE1/0/1",
		Host: "sw1", Level: "critical", Message: "GE1/0/1 down",
	}
	st.PrepareAlert(&al)
	st.AddAlert(al)
	inc := st.ListIncidents("active", 10)[0]

	var hotApplied *settings.DigestConfig
	srv := &Server{
		Store:          st,
		Engine:         rules.NewEngine(),
		Settings:       cfg,
		Ctx:            context.Background(),
		Auth:           users,
		Audit:          aud,
		AuditOK:        true,
		Version:        "test",
		OnDigestChange: func(d settings.DigestConfig) { hotApplied = &d },
	}
	h := srv.Handler()

	doReq := func(method, path, token, csrf, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://localhost"+path, bytes.NewBufferString(body))
		req.Header.Set("Origin", "http://localhost")
		if token != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: token})
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated -> 401
	if rec := doReq("GET", "/api/v1/incidents", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/incidents: want 401, got %d", rec.Code)
	}

	// 2. Viewer GET -> 200
	if rec := doReq("GET", "/api/v1/incidents?state=active", viewerTok, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/incidents: want 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Viewer POST ack -> 403 Forbidden (even with valid CSRF!)
	ackPath := fmt.Sprintf("/api/v1/incidents/%d/ack", inc.ID)
	resPath := fmt.Sprintf("/api/v1/incidents/%d/resolve", inc.ID)
	if rec := doReq("POST", ackPath, viewerTok, viewerSess.CSRF, `{"comment":"try"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST %s: want 403, got %d", ackPath, rec.Code)
	}
	if rec := doReq("POST", resPath, viewerTok, viewerSess.CSRF, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST %s: want 403, got %d", resPath, rec.Code)
	}

	// 4. Operator POST ack without CSRF -> 403
	if rec := doReq("POST", ackPath, opsTok, "", `{"comment":"no csrf"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator POST without CSRF: want 403, got %d", rec.Code)
	}

	// 5. Operator POST ack with CSRF -> 200 & state=acked
	rec := doReq("POST", ackPath, opsTok, opsSess.CSRF, `{"comment":"investigating","silence_minutes":10}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator POST %s: want 200, got %d body=%s", ackPath, rec.Code, rec.Body.String())
	}
	var acked store.Incident
	if err := json.Unmarshal(rec.Body.Bytes(), &acked); err != nil || acked.State != store.IncidentAcked {
		t.Fatalf("expected acked incident response, got %+v err=%v", acked, err)
	}

	// 6. Operator POST resolve with CSRF -> 200 & state=resolved
	rec = doReq("POST", resPath, opsTok, opsSess.CSRF, `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator POST %s: want 200, got %d body=%s", resPath, rec.Code, rec.Body.String())
	}
	var resolved store.Incident
	if err := json.Unmarshal(rec.Body.Bytes(), &resolved); err != nil || resolved.State != store.IncidentResolved {
		t.Fatalf("expected resolved incident response, got %+v err=%v", resolved, err)
	}

	// 7. OpenAPI spec includes all 3 incident routes.
	rec = doReq("GET", "/api/v1/openapi.json", viewerTok, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/openapi.json: want 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	// 8. Digest settings toggle API: admin-only RBAC + persistence + hot-apply.
	if rec := doReq("GET", "/api/v1/notify/digest", viewerTok, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/v1/notify/digest: want 403, got %d", rec.Code)
	}
	if rec := doReq("PUT", "/api/v1/notify/digest", opsTok, opsSess.CSRF, `{"enabled":false,"wait_sec":0,"interval_sec":60}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator PUT /api/v1/notify/digest: want 403, got %d", rec.Code)
	}
	if rec := doReq("PUT", "/api/v1/notify/digest", adminTok, adminSess.CSRF, `{"enabled":false,"wait_sec":0,"interval_sec":90}`); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT /api/v1/notify/digest: want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if hotApplied == nil || hotApplied.Enabled || hotApplied.IntervalSec != 90 {
		t.Fatalf("expected hot-applied disabled digest config, got %+v", hotApplied)
	}
	if saved := cfg.Get().Digest; saved == nil || saved.Enabled || saved.IntervalSec != 90 {
		t.Fatalf("expected persisted digest config, got %+v", saved)
	}

	for _, wantPath := range []string{"/api/v1/incidents", "/api/v1/incidents/{id}/ack", "/api/v1/incidents/{id}/resolve", "/api/v1/notify/digest"} {
		if !strings.Contains(body, wantPath) {
			t.Fatalf("OpenAPI spec missing path %q", wantPath)
		}
	}
}

// The page asks for what is open plus what ended in the chosen period.
func TestIncidentsSince(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	now := time.Now().UTC().Truncate(time.Second)
	raise := func(at time.Time, key string, recovered bool) {
		a := rules.Alert{Time: at, Rule: "Port down", Key: key, Host: "sw1", Severity: "critical", Level: "error", Recovered: recovered, Text: "x"}
		e.st.PrepareAlert(&a)
		e.st.AddAlert(a)
	}
	raise(now.Add(-72*time.Hour), "old and still open", false)
	raise(now.Add(-72*time.Hour), "ended two days ago", false)
	raise(now.Add(-48*time.Hour), "ended two days ago", true)
	raise(now.Add(-72*time.Hour), "ended just now", false)
	raise(now.Add(-time.Minute), "ended just now", true)
	keys := func(query string) (string, int) {
		code, _, body := c.send("GET", "/api/v1/incidents"+query, "", "")
		var got struct{ Incidents []store.Incident }
		if code == 200 {
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatal(err)
			}
		}
		var out []string
		for _, in := range got.Incidents {
			if in.Severity != "critical" {
				t.Errorf("the severity of the rule, not the level of the log: %q", in.Severity)
			}
			out = append(out, in.Key)
		}
		return strings.Join(out, ", "), code
	}
	day := now.Add(-24 * time.Hour).Format(time.RFC3339)
	for query, want := range map[string]string{
		"":                             "ended two days ago",
		"?since=" + day:                "ended just now",
		"?state=active&since=" + day:   "old and still open",
		"?state=resolved&since=" + day: "ended just now",
	} {
		if got, code := keys(query); code != 200 || !strings.Contains(got, want) {
			t.Errorf("%s: %d %q, want %q in it", query, code, got, want)
		}
	}
	if got, _ := keys("?since=" + day); strings.Contains(got, "two days") || !strings.Contains(got, "still open") {
		t.Errorf("open ones always, ended ones only since then: %q", got)
	}
	if _, code := keys("?since=yesterday"); code != 400 {
		t.Errorf("a time that is not one: %d", code)
	}
}
