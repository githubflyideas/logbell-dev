package auth

import (
	"testing"
	"time"
)

func TestExportImport(t *testing.T) {
	s, _ := Open(t.TempDir())
	if _, err := s.Bootstrap("boss", "Root-Bell-2026x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("ann", Viewer, "Viewer-Pass-2026"); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.Login("boss", "Root-Bell-2026x", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	list := s.Export()
	if len(list) != 2 || list[0].Name != "ann" || list[1].Hash == "" {
		t.Fatalf("%+v", list)
	}
	bad := [][]User{
		{{Name: "bad name!", Role: Admin, Hash: "h", Salt: "s", Iter: 600000}},
		{{Name: "a", Role: "god", Hash: "h", Salt: "s", Iter: 600000}},
		{{Name: "a", Role: Admin}},
		{list[1], list[1]},
		{list[0]}, // no administrator
	}
	for i, b := range bad {
		if err := s.Import(b); err == nil {
			t.Fatalf("case %d should be refused", i)
		}
	}
	if _, ok := s.Session(tok); !ok {
		t.Fatal("a refused import should not clear sessions")
	}
	if err := s.Import(list[1:]); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Session(tok); ok {
		t.Fatal("all sessions should be invalid after import")
	}
	if len(s.List()) != 1 {
		t.Fatal("ann should have been removed")
	}
	if _, _, err := s.Login("boss", "Root-Bell-2026x", "1.1.1.1"); err != nil {
		t.Fatal("the original password should log in after import", err)
	}
	s2, _ := Open(s.path[:len(s.path)-len("/users.json")])
	if len(s2.List()) != 1 {
		t.Fatal("should be persisted to disk")
	}
}

func TestThrottle(t *testing.T) {
	s, _ := Open(t.TempDir())
	now := time.Now()
	s.now = func() time.Time { return now }
	for i := 0; i < maxIPFails; i++ {
		if !s.Throttle("k") {
			t.Fatalf("attempt %d should not block", i)
		}
	}
	if s.Throttle("k") {
		t.Fatal("exceeding the limit should block")
	}
	now = now.Add(LockFor + time.Second)
	if !s.Throttle("k") {
		t.Fatal("the block should lift when it expires")
	}
}
