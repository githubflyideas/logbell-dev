package web

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// The System page "log archive" section: directory, days covered, device count, usage, free disk, days queryable in the web UI; the health check includes disk and archive items.
func TestArchiveStatusAPI(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	if code, _ := c.do("GET", "/api/v1/archive", ""); code != 401 {
		t.Fatalf("unauthenticated should get 401: %d", code)
	}
	c.login("admin", adminPass)
	e.arch.Write(syslog.Message{Source: "10.0.0.1", Raw: "hello", Received: time.Now()})
	e.arch.Flush()
	code, m := c.do("GET", "/api/v1/archive", "")
	if code != 200 || m["days"].(float64) != 1 || m["hosts"].(float64) != 1 || m["lines"].(float64) != 1 ||
		!strings.HasSuffix(m["dir"].(string), "hosts") || m["db_retention_days"].(float64) != 0 || m["free_pct"].(float64) <= 0 {
		t.Fatalf("archive overview: %d %v", code, m)
	}
	if code, m = c.do("GET", "/api/v1/health", ""); code != 200 {
		t.Fatalf("health: %d", code)
	}
	names := []string{}
	for _, x := range m["checks"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if j := strings.Join(names, ","); !strings.Contains(j, "disk") || !strings.Contains(j, "archive") {
		t.Fatalf("health check: %v", names)
	}
}
