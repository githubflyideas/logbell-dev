package settings

import (
	"testing"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Whole-config replace: invalid config changes nothing
	cur := s.Get()
	bad := cur
	bad.Rules = []rules.Rule{{Name: ""}}
	if _, err := s.Replace(bad); err == nil {
		t.Fatal("invalid rules should be rejected")
	}
	if len(s.Get().Rules) != len(cur.Rules) {
		t.Fatal("must not change anything on failure")
	}
	n := cur
	n.Rules = cur.Rules[:1]
	got, err := s.Replace(n)
	if err != nil || len(got.Rules) != 1 || got.Notify == nil {
		t.Fatalf("%v %+v", err, got)
	}
	s2, err := Open(dir)
	if err != nil || len(s2.Get().Rules) != 1 {
		t.Fatal("should be persisted after replace")
	}
}
