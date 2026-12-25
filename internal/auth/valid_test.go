package auth

import (
	"testing"
	"time"
)

// A page that is only left open must not keep its login alive for ever.
func TestValidIsNoActivity(t *testing.T) {
	s, _ := openStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	if err := s.Create("night", "operator", "Correct-Horse-2026x"); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.Login("night", "Correct-Horse-2026x", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		now = now.Add(IdleTimeout / 3)
		if !s.Valid(tok) {
			t.Fatal("still within the idle time")
		}
	}
	now = now.Add(time.Second)
	if s.Valid(tok) || s.Valid("") || s.Valid("other") {
		t.Fatal("idle for too long, or never issued")
	}
	if _, ok := s.Session(tok); ok {
		t.Fatal("the session must have ended")
	}
}
