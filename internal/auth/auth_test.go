package auth

import (
	"testing"
	"time"
)

func TestPasswordPolicy(t *testing.T) {
	for p, ok := range map[string]bool{"short1A!": false, "alllowercaseletters": false, "Abcdefgh1234": true,
		"abcdefgh12!!": true, "admin-Pass1234": false, "Velvet-Pass12": true} {
		if err := CheckPassword("admin", p); (err == nil) != ok {
			t.Errorf("%q: %v", p, err)
		}
	}
	for i := 0; i < 2000; i++ { // random results need many checks; one pass proves nothing
		if p := RandomPasswordFor("bob"); CheckPassword("bob", p) != nil {
			t.Fatalf("random password should satisfy the policy: %s", p)
		}
	}
}

func TestLoginLockAndSession(t *testing.T) {
	s, _ := Open(t.TempDir())
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	if _, err := s.Bootstrap("admin", "Correct-Horse-9"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxFails-1; i++ {
		if _, _, err := s.Login("admin", "wrong", "1.1.1.1"); err != ErrBadLogin {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Login("admin", "wrong", "1.1.1.1"); err != ErrLocked {
		t.Fatalf("failure %d should lock: %v", MaxFails, err)
	}
	if _, _, err := s.Login("admin", "Correct-Horse-9", "1.1.1.1"); err != ErrLocked {
		t.Fatal("even the correct password must not log in while locked")
	}
	now = now.Add(LockFor + time.Second)
	tok, _, err := s.Login("admin", "Correct-Horse-9", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Session(tok); !ok {
		t.Fatal("session should be valid")
	}
	now = now.Add(IdleTimeout + time.Second)
	if _, ok := s.Session(tok); ok {
		t.Fatal("session should expire after the idle timeout")
	}
	// the last administrator cannot be removed
	if err := s.Update("admin", Viewer, false, ""); err == nil {
		t.Fatal("removing the last administrator should not be allowed")
	}
	// can log in again after persistence
	s2, _ := Open(s.path[:len(s.path)-len("/users.json")])
	if _, _, err := s2.Login("admin", "Correct-Horse-9", "2.2.2.2"); err != nil {
		t.Fatal(err)
	}
}

func TestRememberSession(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	const pass = "Correct-Horse-9"
	if _, err = s.Bootstrap("admin", pass); err != nil {
		t.Fatal(err)
	}
	login := func() string {
		token, session, err := s.LoginWithRemember("admin", pass, "", true)
		if err != nil || !session.Remember {
			t.Fatalf("login: %v", err)
		}
		return token
	}
	check := func(tok string, want bool) {
		t.Helper()
		if _, ok := s.Session(tok); ok != want {
			t.Fatalf("valid=%v, want %v", ok, want)
		}
	}
	tok := login()
	now = now.Add(6 * 24 * time.Hour)
	s.GC()
	check(tok, true)
	now = now.Add(24 * time.Hour)
	check(tok, false)
	tok = login()
	s.Logout(tok)
	check(tok, false)
	tok = login()
	if err := s.ChangePassword("admin", pass, "Another-Horse-77"); err != nil {
		t.Fatal(err)
	}
	check(tok, false)
	if err := s.create("bob", Viewer, pass, false, true); err != nil {
		t.Fatal(err)
	}
	tok, _, err = s.LoginWithRemember("bob", pass, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Update("bob", Viewer, true, ""); err != nil {
		t.Fatal(err)
	}
	check(tok, false)
}
