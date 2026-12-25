package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Rule summary endpoint: whatever rule the editor sends, it returns the plain-language summary, from the same generator as the template cards.
func TestRuleSummaryEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)

	cases := []struct {
		body string
		want []string
	}{
		{`{"rule":{"name":"Port","severity":"warning","events":["port_down"],"group_fields":["interface"],"cooldown":"10m"}}`,
			[]string{"event \"Port down\"", "further split by Port", "alert on the first occurrence", "silent for 10 minutes"}},
		{`{"rule":{"name":"Flapping","events":["port_down","port_up"],"count":4,"window":"10m","cooldown":"30m"}}`,
			[]string{"at least 4 times within 10 minutes", "silent for 30 minutes"}},
		{`{"rule":{"name":"Ratio","ratio_pct":5,"ratio_min":20,"window":"5m"}}`,
			[]string{"at least 5%", "at least 20 entries"}},
		{`{"rule":{"name":"Regex","match":"(?i)down","exclude":"test","hosts":["sw1"]}}`,
			[]string{"text matches regex (?i)down", "excluding logs that match test", "only devices sw1"}},
		{`{"rule":{"name":"Absence","events":["reboot"],"absent":"26h"}}`,
			[]string{"more than 26 hours without recurring"}},
	}
	for _, tc := range cases {
		code, m := c.do("POST", "/api/v1/rules/summary", tc.body)
		if code != 200 {
			t.Fatalf("summary: %d %v", code, m)
		}
		got, _ := m["summary"].(string)
		if parts, _ := m["parts"].([]any); len(parts) != strings.Count(got, "; ")+1 {
			t.Errorf("summary=%q does not match the phrases for the console: %v", got, m["parts"])
		}
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("summary=%q is missing %q", got, w)
			}
		}
	}

	// Bad JSON returns the unified error format
	code, m := c.do("POST", "/api/v1/rules/summary", `{`)
	if code != 400 || errCode(m) != ErrInvalidJSON {
		t.Errorf("bad json: %d %v", code, m)
	}

	// The templates endpoint carries description fields: summary, tuning, and default_on all present
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/rules/templates", nil)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("templates: %d", resp.StatusCode)
	}
	var tpls []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tpls); err != nil {
		t.Fatal(err)
	}
	if len(tpls) == 0 {
		t.Fatal("templates is empty")
	}
	on := 0
	for _, tp := range tpls {
		for _, k := range []string{"desc", "summary", "tuning", "sample"} {
			if s, _ := tp[k].(string); s == "" {
				t.Errorf("template %v is missing %s", tp["rule"], k)
			}
		}
		if tp["default_on"] == true {
			on++
		}
	}
	if on != 29 {
		t.Errorf("%d default_on templates, want 29", on)
	}
}
