package web

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func get(t *testing.T, url string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// Probes must work without a login, and must not need a session cookie or CSRF token.
func TestOpsEndpointsArePublic(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/healthz", "/readyz", "/api/v1/version"} {
		code, _, _ := get(t, e.srv.URL+p)
		if code == 401 || code == 302 || code == 403 {
			t.Errorf("%s demands a login (%d)", p, code)
		}
	}
}

func TestVersionEndpoint(t *testing.T) {
	e := newEnv(t)
	code, body, h := get(t, e.srv.URL+"/api/v1/version")
	if code != 200 || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %v", code, h)
	}
	for _, want := range []string{`"product":"LogBell"`, `"api":"v1"`, `"version":"dev"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
}

// Ready means "can take traffic": 503 and the failing checks when the syslog listener is down, 200 once it is up.
func TestReadyzFollowsFatalChecksOnly(t *testing.T) {
	e := newEnv(t)
	syslog.Stats.Up.Store(false)
	code, body, _ := get(t, e.srv.URL+"/readyz")
	if code != 503 || !strings.Contains(body, `"ready":false`) || !strings.Contains(body, "syslog_listener") {
		t.Fatalf("listener down: %d %s", code, body)
	}
	syslog.Stats.Up.Store(true)
	defer syslog.Stats.Up.Store(false)
	code, body, _ = get(t, e.srv.URL+"/readyz")
	if code != 200 || !strings.Contains(body, `"ready":true`) {
		t.Fatalf("listener up: %d %s", code, body)
	}
}
