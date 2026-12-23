package health

import (
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	now := time.Now()
	if r := Evaluate([]Check{{Name: "a", OK: true}}, now); r.Status != "ok" || r.HTTPStatus() != 200 {
		t.Fatal(r)
	}
	if r := Evaluate([]Check{{Name: "a", OK: true}, {Name: "b"}}, now); r.Status != "degraded" || r.HTTPStatus() != 200 {
		t.Fatal(r)
	}
	if r := Evaluate([]Check{{Name: "b"}, {Name: "c", Fatal: true}}, now); r.Status != "fail" || r.HTTPStatus() != 503 {
		t.Fatal(r)
	}
}
