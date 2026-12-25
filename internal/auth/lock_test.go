package auth

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Bootstrap("admin", "Start-Pass-2026"); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// Checking a password takes a good part of a second by design. Every request of every signed-in
// user used to wait for it.
func TestSessionsDoNotWaitForAPasswordCheck(t *testing.T) {
	s, _ := openStore(t)
	tok, _, err := s.Login("admin", "Start-Pass-2026", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	s.checkPassword("admin", "x")
	one := time.Since(started)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3; i++ {
			s.Login("nobody", "Wrong-Pass-2026", "10.0.0.2")
		}
	}()
	var slowest time.Duration
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
			at := time.Now()
			if _, ok := s.Session(tok); !ok {
				t.Fatal("the session must stay valid")
			}
			slowest = max(slowest, time.Since(at))
			time.Sleep(time.Millisecond)
		}
	}
	if slowest > one/2 {
		t.Fatalf("a session check took %v while passwords were checked (one check takes %v)", slowest, one)
	}
}

// Taking the hash out of the lock must not let parallel guesses slip past the limit.
func TestParallelGuessesAreStillLimited(t *testing.T) {
	s, _ := openStore(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	tried := 0
	for i := 0; i < 4*MaxFails; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.Login("admin", "Wrong-Pass-2026", "10.0.0.9"); errors.Is(err, ErrBadLogin) {
				mu.Lock()
				tried++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if tried >= MaxFails {
		t.Fatalf("%d guesses were checked, the limit is %d", tried, MaxFails)
	}
	if _, _, err := s.Login("admin", "Start-Pass-2026", "10.0.0.9"); !errors.Is(err, ErrLocked) {
		t.Fatalf("the account must be locked: %v", err)
	}
}

// An account changed while its password is being checked: the result of the check no longer counts.
func TestAccountChangedDuringTheCheck(t *testing.T) {
	s, _ := openStore(t)
	if err := s.Create("bob", Viewer, "First-Pass-2026"); err != nil {
		t.Fatal(err)
	}
	s.login.Lock() // the sign-in below waits here, after which the account is a different one
	result := make(chan error, 2)
	go func() { _, _, err := s.Login("bob", "First-Pass-2026", "10.0.0.1"); result <- err }()
	go func() { result <- s.ChangePassword("bob", "First-Pass-2026", "Third-Pass-2026") }()
	if err := s.Update("bob", Viewer, true, "Second-Pass-2026"); err != nil {
		t.Fatal(err)
	}
	s.login.Unlock()
	for i := 0; i < 2; i++ {
		if err := <-result; err == nil {
			t.Fatal("neither the old password nor a disabled account may work")
		}
	}
	if err := s.Update("bob", Viewer, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login("bob", "Second-Pass-2026", "10.0.0.1"); err != nil {
		t.Fatalf("the administrator's password must be the one in force: %v", err)
	}
}

// Accounts that cannot be saved are an error, and the file that is there stays readable.
func TestFailedSaveKeepsTheAccountsFile(t *testing.T) {
	s, dir := openStore(t)
	if err := os.Mkdir(filepath.Join(dir, "users.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("carol", Viewer, "Carol-Pass-2026"); err == nil {
		t.Fatal("the failure must be reported")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := again.Login("admin", "Start-Pass-2026", "10.0.0.1"); err != nil {
		t.Fatalf("sign-in after a failed save: %v", err)
	}
}
