package health

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestEvaluateTable(t *testing.T) {
	ok := Check{Name: "a", OK: true}
	softFail := Check{Name: "b", OK: false}
	hardFail := Check{Name: "c", OK: false, Fatal: true}
	hardOK := Check{Name: "d", OK: true, Fatal: true}
	now := time.Now()
	cases := []struct {
		name   string
		checks []Check
		status string
		http   int
	}{
		{"none", nil, "ok", 200},
		{"all ok", []Check{ok, hardOK}, "ok", 200},
		{"one soft failure", []Check{ok, softFail}, "degraded", 200},
		{"many soft failures", []Check{softFail, softFail}, "degraded", 200},
		{"fatal failure", []Check{ok, hardFail}, "fail", 503},
		{"fatal beats soft whatever the order", []Check{softFail, hardFail}, "fail", 503},
		{"fatal first", []Check{hardFail, softFail, ok}, "fail", 503},
		{"a passing fatal check is not a failure", []Check{hardOK, softFail}, "degraded", 200},
	}
	for _, c := range cases {
		r := Evaluate(c.checks, now)
		if r.Status != c.status || r.HTTPStatus() != c.http || !r.Time.Equal(now) || len(r.Checks) != len(c.checks) {
			t.Errorf("%s: %+v http=%d", c.name, r, r.HTTPStatus())
		}
	}
	if (Report{Status: "weird"}).HTTPStatus() != http.StatusOK {
		t.Error("only fail is 503")
	}
}

func TestReportJSONShape(t *testing.T) {
	r := Evaluate([]Check{{Name: "db", OK: false, Fatal: true, Detail: "locked"}, {Name: "disk", OK: true}}, time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC))
	b, _ := json.Marshal(r)
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["status"] != "fail" || m["time"] == nil {
		t.Fatalf("%s", b)
	}
	cs := m["checks"].([]any)
	first := cs[0].(map[string]any)
	if first["name"] != "db" || first["ok"] != false || first["detail"] != "locked" {
		t.Fatalf("%s", b)
	}
	if _, leaked := first["Fatal"]; leaked {
		t.Fatal("Fatal is an internal flag")
	}
	if second := cs[1].(map[string]any); second["detail"] != nil {
		t.Fatalf("empty detail must be omitted: %s", b)
	}
}
