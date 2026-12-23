package web

import (
	"strings"
	"testing"
)

// A contradictory rule saves successfully but carries warnings; a normal rule keeps the old array response (no warnings wrapper).
func TestPutRulesLogicWarnings(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)

	bad := `[{"enabled":true,"name":"Contradiction","conds":[
		{"field":"state","op":"contains","value":"down"},
		{"field":"state","op":"ncontains","value":"down"}]}]`
	code, m := c.do("PUT", "/api/v1/rules", bad)
	if code != 200 {
		t.Fatalf("contradictory rule must still save: %d %v", code, m)
	}
	ws, _ := m["warnings"].([]any)
	if len(ws) == 0 || !strings.Contains(ws[0].(string), "never") {
		t.Fatalf("expected never-fire warning, got %v", m)
	}
	if r := e.cfg.Get().Rules; len(r) != 1 || r[0].Name != "Contradiction" {
		t.Fatalf("rule not stored: %+v", r)
	}

	good := `[{"enabled":true,"name":"Normal","events":["port_down"]}]`
	code, m = c.do("PUT", "/api/v1/rules", good)
	if code != 200 {
		t.Fatalf("put good: %d %v", code, m)
	}
	if _, wrapped := m["warnings"]; wrapped {
		t.Fatalf("clean save must keep the plain array response, got %v", m)
	}

	// The test trigger also carries warnings
	body := `{"line":"x","rules":` + bad + `}`
	code, m = c.do("POST", "/api/v1/rules/test", body)
	ws, _ = m["warnings"].([]any)
	if code != 200 || len(ws) == 0 {
		t.Fatalf("test endpoint warnings: %d %v", code, m)
	}
}

// The test trigger carries no warning content for a normal rule; an always-firing rule warns on save but is not blocked.
func TestPutRulesAlwaysFireWarning(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)

	code, m := c.do("PUT", "/api/v1/rules", `[{"enabled":true,"name":"Catch-all","match":".*"}]`)
	if code != 200 {
		t.Fatalf("put: %d %v", code, m)
	}
	ws, _ := m["warnings"].([]any)
	found := false
	for _, w := range ws {
		if s, ok := w.(string); ok && strings.Contains(s, "every log") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected always-fire warning, got %v", m)
	}

	code, m = c.do("POST", "/api/v1/rules/test",
		`{"line":"hello","rules":[{"enabled":true,"name":"Normal","events":["port_down"]}]}`)
	if code != 200 {
		t.Fatalf("test: %d %v", code, m)
	}
	if ws, _ := m["warnings"].([]any); len(ws) != 0 {
		t.Fatalf("clean rule must have no warnings, got %v", ws)
	}
}

// Duplicate rules warn on save; disabling one of them stops the warning.
func TestPutRulesDuplicateWarning(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)

	dup := `[{"enabled":true,"name":"One","events":["port_down"]},
		{"enabled":true,"name":"Two","events":["port_down"]}]`
	code, m := c.do("PUT", "/api/v1/rules", dup)
	ws, _ := m["warnings"].([]any)
	if code != 200 || len(ws) == 0 {
		t.Fatalf("duplicate warning expected: %d %v", code, m)
	}

	oneOff := `[{"enabled":true,"name":"One","events":["port_down"]},
		{"enabled":false,"name":"Two","events":["port_down"]}]`
	code, m = c.do("PUT", "/api/v1/rules", oneOff)
	if code != 200 {
		t.Fatalf("put: %d %v", code, m)
	}
	if _, wrapped := m["warnings"]; wrapped {
		t.Fatalf("disabled duplicate must not warn, got %v", m)
	}
}
