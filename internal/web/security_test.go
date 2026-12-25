package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Every mutating endpoint needs a Chinese operation name in the audit log; otherwise the audit page shows a raw path like "PUT /api/v1/sources",
// which admins cannot read. Login and logout are recorded separately in the login handler,
// and a question that changes nothing is not recorded at all.
func TestEveryMutatingRouteHasAnAuditName(t *testing.T) {
	for _, r := range apiRoutes {
		if r.Method == "GET" || r.Path == "/api/v1/login" || r.Path == "/api/v1/logout" || asks[r.Path] {
			continue
		}
		if actions[r.Method+" "+r.Path] == "" {
			t.Errorf("%s %s has no Chinese operation name in the audit log (actions in security.go)", r.Method, r.Path)
		}
	}
}

// TestLoginRejectsCrossSiteRequests: POST /api/v1/login has no session yet, so it relies on the same-origin check;
// cross-site Sec-Fetch-Site or a mismatched Origin is rejected with 403, while same-origin and header-less clients still log in.
func TestLoginRejectsCrossSiteRequests(t *testing.T) {
	e := newEnv(t)
	body := `{"user":"admin","password":"` + adminPass + `"}`
	post := func(headers map[string]string) (int, map[string]any) {
		req, err := http.NewRequest("POST", e.srv.URL+"/api/v1/login", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m) // error bodies are JSON too; decode failure shows up in the assertions
		return resp.StatusCode, m
	}
	host := strings.TrimPrefix(e.srv.URL, "http://")
	for name, h := range map[string]map[string]string{
		"cross-site fetch":  {"Sec-Fetch-Site": "cross-site"},
		"same-site fetch":   {"Sec-Fetch-Site": "same-site"},
		"mismatched origin": {"Origin": "http://evil.example"},
		"null origin":       {"Origin": "null"},
		"origin other port": {"Origin": "http://" + host + "0"},
		"cross-site + same": {"Sec-Fetch-Site": "cross-site", "Origin": "http://" + host},
	} {
		if code, m := post(h); code != http.StatusForbidden || errCode(m) != ErrCSRF {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
	for name, h := range map[string]map[string]string{
		"no headers":        nil,
		"same-origin fetch": {"Sec-Fetch-Site": "same-origin", "Origin": "http://" + host},
		"direct navigation": {"Sec-Fetch-Site": "none"},
		"matching origin":   {"Origin": "http://" + host},
	} {
		if code, m := post(h); code != http.StatusOK {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
}
