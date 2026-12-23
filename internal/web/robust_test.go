package web

import (
	"math/rand"
	"strings"
	"testing"
)

// No endpoint may answer 5xx to bad input from an authenticated admin: malformed, hostile or oversized bodies
// must be rejected with a 4xx JSON error, never crash the handler or leak a stack trace.
func TestNoServerErrorsOnHostileBodies(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	bodies := []string{
		``, `null`, `{}`, `[]`, `0`, `"str"`, `[null]`, `[[]]`, `{"a":`, `[{"name":1}]`, `[{"enabled":"yes"}]`,
		`{"enabled":"maybe"}`, `[{"name":"` + strings.Repeat("x", 100000) + `"}]`, "\x00\x01\x02", `[{"match":"(?"}]`,
		`[{"count":-5,"window":"-1h"}]`, `[{"count":99999999999999999999}]`, `{"__proto__":{"x":1}}`, `[{"url":"javascript:alert(1)"}]`,
		`[{"addr":"` + strings.Repeat("9", 5000) + `"}]`, `[` + strings.Repeat(`{"name":"r"},`, 300) + `{"name":"last"}]`,
	}
	writes := []struct{ method, path string }{
		{"PUT", "/api/v1/rules"}, {"POST", "/api/v1/rules/test"}, {"PUT", "/api/v1/notify"}, {"POST", "/api/v1/notify/test"},
		{"PUT", "/api/v1/syslog-addr"}, {"POST", "/api/v1/users"}, {"POST", "/api/v1/password"},
	}
	for _, w := range writes {
		for i, b := range bodies {
			code, m := c.do(w.method, w.path, b)
			if code >= 500 {
				t.Errorf("%s %s body#%d → %d %v", w.method, w.path, i, code, m)
			}
			if code >= 400 && m != nil && errCode(m) == "" {
				t.Errorf("%s %s body#%d → %d without a structured error", w.method, w.path, i, code)
			}
		}
	}
}

// The same, with random JSON-ish junk, and the server must keep serving afterwards.
func TestRandomJunkDoesNotWedgeTheServer(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	rng := rand.New(rand.NewSource(99))
	alphabet := []string{`{`, `}`, `[`, `]`, `"`, `:`, `,`, `null`, `true`, `1e999`, `"name"`, `"match"`, `"addr"`, `\u0000`, `"x"`}
	for i := 0; i < 300; i++ {
		var b strings.Builder
		for j := rng.Intn(25); j >= 0; j-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		for _, p := range []string{"/api/v1/rules", "/api/v1/notify"} {
			if code, _ := c.do("PUT", p, b.String()); code >= 500 {
				t.Fatalf("PUT %s %q → %d", p, b.String(), code)
			}
		}
	}
	if code, _ := c.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("server stopped answering normally: %d", code)
	}
}

// A request body larger than the limit is refused rather than buffered without bound.
func TestOversizedBodyIsRefused(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	big := `[{"name":"` + strings.Repeat("a", 8<<20) + `"}]`
	code, _ := c.do("PUT", "/api/v1/rules", big)
	if code < 400 || code >= 500 {
		t.Fatalf("8 MiB body → %d, want a 4xx", code)
	}
}
