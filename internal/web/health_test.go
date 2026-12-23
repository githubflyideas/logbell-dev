package web

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
)

func TestRuleHealthEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	body := `[{"name":"Port","enabled":true,"events":["port_down"]},{"name":"Shadow","enabled":true,"mode":"shadow","events":["bgp_down"]}]`
	if code, m := c.do("PUT", "/api/v1/rules", body); code != 200 {
		t.Fatalf("put rules: %d %v", code, m)
	}
	e.st.RecordMatch("Port", time.Now())
	e.st.AddAlert(rules.Alert{Time: time.Now(), Rule: "Shadow", Severity: "warning", Shadow: true})

	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/rules/health", nil)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status: %d", resp.StatusCode)
	}
	var hs []struct {
		Rule      string   `json:"rule"`
		Matches7d int64    `json:"matches_7d"`
		Shadow7d  int64    `json:"shadow_7d"`
		Flags     []string `json:"flags"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&hs); err != nil || len(hs) != 2 {
		t.Fatalf("health shape: %v %+v", err, hs)
	}
	if hs[0].Rule != "Port" || hs[0].Matches7d != 1 {
		t.Errorf("port health: %+v", hs[0])
	}
	if hs[1].Rule != "Shadow" || hs[1].Shadow7d != 1 {
		t.Errorf("shadow health: %+v", hs[1])
	}
	// Not visible when logged out
	anon := e.client()
	if code, _ := anon.do("GET", "/api/v1/rules/health", ""); code != http.StatusUnauthorized {
		t.Errorf("anon health: %d", code)
	}
}

// An "expected but absent" rule can be saved via the API and read back unchanged; times that are too short or too long are rejected.
func TestAbsentRuleRoundTrip(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	if code, m := c.do("PUT", "/api/v1/rules", `[{"name":"Backup missing","enabled":true,"match":"backup completed","absent":"26h"}]`); code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	var got []map[string]any
	c.getJSON("/api/v1/rules", &got)
	if len(got) != 1 || got[0]["absent"] != "26h" {
		t.Fatalf("read back: %v", got)
	}
	for _, bad := range []string{"1m", "200h"} {
		if code, _ := c.do("PUT", "/api/v1/rules", `[{"name":"x","enabled":true,"match":"a","absent":"`+bad+`"}]`); code != 400 {
			t.Fatalf("absent=%s should get 400: %d", bad, code)
		}
	}
}

// When saving rules via the API, blank entries in hosts are rejected (they must not quietly become "any device" or "match logs with no hostname").
func TestPutRulesRejectsBlankHosts(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for _, h := range []string{`[""]`, `["  "]`, `["sw1",""]`} {
		if code, _ := c.do("PUT", "/api/v1/rules", `[{"name":"x","enabled":true,"match":"a","hosts":`+h+`}]`); code != 400 {
			t.Fatalf("hosts=%s should get 400: %d", h, code)
		}
	}
	if code, _ := c.do("PUT", "/api/v1/rules", `[{"name":"x","enabled":true,"match":"a","hosts":["sw1"]}]`); code != 200 {
		t.Fatalf("normal hosts should save: %d", code)
	}
}

func TestSuggestRuleAPI(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	code, m := c.do("POST", "/api/v1/rules/suggest", `{"line":"<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent"}`)
	if code != 200 || m["host"] != "sw1" || m["module"] != "BGP" || m["name"] == "" {
		t.Fatalf("suggest: %d %v", code, m)
	}
	if kws, _ := m["keywords"].([]any); len(kws) == 0 {
		t.Fatalf("should have keywords: %v", m)
	}
	if code, _ := c.do("POST", "/api/v1/rules/suggest", `{"line":"  "}`); code != 400 {
		t.Fatalf("empty log line should get 400: %d", code)
	}
	v := e.userClient(auth.Viewer)
	if code, _ := v.do("POST", "/api/v1/rules/suggest", `{"line":"x"}`); code != 403 {
		t.Fatalf("read-only account must not be able to use it: %d", code)
	}
}
