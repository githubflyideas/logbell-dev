package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A hand-edited or corrupt users.json (salt not base64, zero iterations, empty hash) lets no password log in.
func TestTamperedHashNeverMatches(t *testing.T) {
	for name, u := range map[string]User{
		"bad salt":  {Salt: "%%%not-base64", Iter: 1000, Hash: "x"},
		"zero iter": {Salt: "c2FsdA==", Iter: 0, Hash: ""},
		"neg iter":  {Salt: "c2FsdA==", Iter: -5, Hash: ""},
		"no hash":   {Salt: "c2FsdA==", Iter: 1000, Hash: ""},
	} {
		for _, p := range []string{"", pw, "anything"} {
			if u.verify(p) {
				t.Errorf("%s: password %q accepted", name, p)
			}
		}
	}
}

func TestOpenReportsCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "users.json"), []byte("[{not json"), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("a corrupt users.json must stop startup with an error, not silently start with no accounts")
	}
	dir2 := t.TempDir()
	os.Mkdir(filepath.Join(dir2, "users.json"), 0o700) // unreadable (it is a directory)
	if _, err := Open(dir2); err == nil {
		t.Fatal("an unreadable users.json must be reported")
	}
}

func TestDisabledUserLooksLikeABadPassword(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Create("ops", Operator, pw); err != nil {
		t.Fatal(err)
	}
	if err := s.Update("ops", Operator, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login("ops", pw, "10.0.0.1"); !errors.Is(err, ErrBadLogin) {
		t.Fatalf("disabled account with the right password: %v (must not reveal that the password was right)", err)
	}
}

// Password spraying across usernames: after 20 failures from one source IP the whole IP is locked, even if each username was tried once.
func TestPasswordSprayLocksTheSourceIP(t *testing.T) {
	s, now := newStore(t)
	if err := s.Create("real", Viewer, pw); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxIPFails; i++ {
		s.Login(fmt.Sprintf("guess%d", i), "Wrong-Password-1", "203.0.113.9")
	}
	if _, _, err := s.Login("real", pw, "203.0.113.9"); !errors.Is(err, ErrLocked) {
		t.Fatalf("the spraying IP must be locked even for a correct login: %v", err)
	}
	if _, _, err := s.Login("real", pw, "10.0.0.5"); err != nil {
		t.Fatalf("other IPs are not affected: %v", err)
	}
	*now = now.Add(LockFor + failWindow + time.Second)
	if _, _, err := s.Login("real", pw, "203.0.113.9"); err != nil {
		t.Fatalf("the lock ends: %v", err)
	}
}

// User lock boundaries: the 5th failure locks; during the lock even the right password fails; afterwards it logs in and clears the count.
func TestUserLockTimeline(t *testing.T) {
	s, now := newStore(t)
	s.Create("bob", Viewer, pw)
	for i := 1; i < MaxFails; i++ {
		if _, _, err := s.Login("bob", "nope-nope-nope", "10.0.0.1"); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("fail %d: %v", i, err)
		}
	}
	if _, _, err := s.Login("bob", "nope-nope-nope", "10.0.0.2"); !errors.Is(err, ErrLocked) {
		t.Fatalf("fail %d locks the account (from any IP): %v", MaxFails, err)
	}
	*now = now.Add(LockFor - time.Second)
	if _, _, err := s.Login("bob", pw, "10.0.0.3"); !errors.Is(err, ErrLocked) {
		t.Fatalf("still locked just before the end: %v", err)
	}
	*now = now.Add(2 * time.Second)
	if _, _, err := s.Login("bob", pw, "10.0.0.3"); err != nil {
		t.Fatalf("unlocked after %v: %v", LockFor, err)
	}
	// a successful login clears the count: one more failure does not lock at once
	if _, _, err := s.Login("bob", "nope-nope-nope", "10.0.0.3"); !errors.Is(err, ErrBadLogin) {
		t.Fatalf("counter reset after success: %v", err)
	}
}

func TestSessionTimeoutsAtTheBoundary(t *testing.T) {
	s, now := newStore(t)
	s.Create("eve", Viewer, pw)
	tok, _, err := s.Login("eve", pw, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(IdleTimeout)
	if _, ok := s.Session(tok); !ok {
		t.Fatal("exactly the idle timeout is still valid, and use refreshes it")
	}
	*now = now.Add(IdleTimeout + time.Second)
	if _, ok := s.Session(tok); ok {
		t.Fatal("idle too long: expired")
	}
	if _, ok := s.Session(tok); ok {
		t.Fatal("an expired session stays gone")
	}
	// constant use still has an absolute limit
	tok, _, _ = s.Login("eve", pw, "10.0.0.1")
	for elapsed := time.Duration(0); elapsed < AbsTimeout; elapsed += 20 * time.Minute {
		*now = now.Add(20 * time.Minute)
		s.Session(tok)
	}
	*now = now.Add(time.Minute)
	if _, ok := s.Session(tok); ok {
		t.Fatalf("a session in constant use still ends after %v", AbsTimeout)
	}
	if _, ok := s.Session(""); ok {
		t.Fatal("empty token")
	}
	if _, ok := s.Session("not-a-real-token"); ok {
		t.Fatal("unknown token")
	}
}

func TestSessionReturnsACopy(t *testing.T) {
	s, _ := newStore(t)
	s.Create("cp", Viewer, pw)
	tok, _, _ := s.Login("cp", pw, "10.0.0.1")
	sess, _ := s.Session(tok)
	sess.Role = Admin // editing the returned value cannot escalate
	if again, _ := s.Session(tok); again.Role != Viewer {
		t.Fatalf("Session must return a copy, got role %s", again.Role)
	}
}

// GC removes only expired sessions and failure records: active locks must stay, or cleaning up would unlock them.
func TestGCKeepsActiveLocks(t *testing.T) {
	s, now := newStore(t)
	s.Create("gc", Viewer, pw)
	for i := 0; i < MaxFails; i++ {
		s.Login("gc", "nope-nope-nope", "10.0.0.1")
	}
	*now = now.Add(LockFor - time.Minute) // still within the lock
	s.GC()
	if !s.locked("u:gc", s.now()) {
		t.Fatal("GC must not lift an active lock")
	}
	*now = now.Add(LockFor)
	s.GC()
	if _, ok := s.fails["u:gc"]; ok {
		t.Fatal("expired fail records are removed")
	}
}
