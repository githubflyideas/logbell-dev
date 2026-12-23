package auth

import (
	"strings"
	"testing"
	"time"
)

const pw = "Correct-Horse-9"

func newStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, &now
}

func TestAllows(t *testing.T) {
	cases := []struct {
		have, need string
		want       bool
	}{
		{Admin, Admin, true}, {Admin, Operator, true}, {Admin, Viewer, true},
		{Operator, Admin, false}, {Operator, Operator, true}, {Operator, Viewer, true},
		{Viewer, Operator, false}, {Viewer, Viewer, true},
		{"", Viewer, false}, {"root", Viewer, false}, {Admin, "root", false}, {Admin, "", false},
	}
	for _, c := range cases {
		if got := Allows(c.have, c.need); got != c.want {
			t.Errorf("Allows(%q,%q)=%v", c.have, c.need, got)
		}
	}
}

func TestBootstrap(t *testing.T) {
	s, _ := newStore(t)
	if !s.Empty() {
		t.Fatal("new store has users")
	}
	got, err := s.Bootstrap("admin", "")
	if err != nil || got == "" || CheckPassword("admin", got) != nil {
		t.Fatalf("generated password: %q %v", got, err)
	}
	if !s.MustChange("admin") {
		t.Fatal("a generated password must be changed at first login")
	}
	if again, err := s.Bootstrap("other", pw); err != nil || again != "" || len(s.List()) != 1 {
		t.Fatalf("bootstrap must do nothing once an account exists: %q %v", again, err)
	}
	s2, _ := newStore(t)
	if _, err := s2.Bootstrap("admin", "weak"); err == nil {
		t.Fatal("weak chosen password accepted")
	}
	s3, _ := newStore(t)
	if _, err := s3.Bootstrap("admin", pw); err != nil || s3.MustChange("admin") {
		t.Fatal("a chosen password needs no forced change")
	}
	if s3.MustChange("nobody") {
		t.Fatal("unknown user")
	}
}

func TestCreateValidation(t *testing.T) {
	s, _ := newStore(t)
	s.Bootstrap("admin", pw)
	for _, c := range []struct{ name, role, pass string }{
		{"", Viewer, pw}, {"bob", "root", pw}, {"bob", Viewer, "short"}, {"admin", Viewer, pw}, {"has space", Viewer, pw},
	} {
		if err := s.Create(c.name, c.role, c.pass); err == nil {
			t.Errorf("Create(%q,%q) accepted", c.name, c.role)
		}
	}
	if err := s.Create("bob", Operator, "Velvet-Anchor-77"); err != nil {
		t.Fatal(err)
	}
	if !s.MustChange("bob") {
		t.Fatal("new accounts must change their password")
	}
	if n := len(s.List()); n != 2 {
		t.Fatalf("users %d", n)
	}
	for _, u := range s.List() {
		if u.Hash != "" || u.Salt != "" {
			t.Fatal("List leaks password material")
		}
	}
}

func TestUpdateAndDelete(t *testing.T) {
	s, _ := newStore(t)
	s.Bootstrap("admin", pw)
	s.Create("bob", Admin, "Velvet-Anchor-77")
	tok, _, err := s.Login("bob", "Velvet-Anchor-77", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update("nobody", Viewer, false, ""); err == nil {
		t.Error("unknown user")
	}
	if err := s.Update("bob", "root", false, ""); err == nil {
		t.Error("unknown role")
	}
	if err := s.Update("bob", Viewer, false, "weak"); err == nil {
		t.Error("weak reset password")
	}
	// demoting one of two admins is fine and ends that person's sessions
	if err := s.Update("bob", Viewer, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Session(tok); ok {
		t.Fatal("changing a role must end the user's sessions")
	}
	// the last admin can be neither demoted, disabled nor deleted
	for _, f := range []func() error{
		func() error { return s.Update("admin", Viewer, false, "") },
		func() error { return s.Update("admin", Admin, true, "") },
		func() error { return s.Delete("admin") },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "administrator") {
			t.Errorf("last admin protection: %v", err)
		}
	}
	// a disabled admin does not count, so the remaining one is protected
	s.Update("bob", Admin, false, "")
	if err := s.Update("bob", Admin, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login("bob", "Velvet-Anchor-77", "1.1.1.1"); err == nil {
		t.Fatal("disabled user logged in")
	}
	if err := s.Delete("admin"); err == nil {
		t.Fatal("deleted the only enabled admin")
	}
	// resetting a password forces a change
	if err := s.Update("bob", Viewer, false, "Brand-New-Pass-5"); err != nil || !s.MustChange("bob") {
		t.Fatalf("reset: %v", err)
	}
	if _, _, err := s.Login("bob", "Brand-New-Pass-5", "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("bob"); err == nil {
		t.Fatal("delete twice")
	}
	if _, _, err := s.Login("bob", "Brand-New-Pass-5", "1.1.1.1"); err == nil {
		t.Fatal("deleted user logged in")
	}
}

func TestChangePassword(t *testing.T) {
	s, _ := newStore(t)
	s.Bootstrap("admin", "")
	s.Create("bob", Viewer, "Velvet-Anchor-77")
	for _, c := range []struct{ old, new, want string }{
		{"wrong", "New-Secret-123", "the current password"},
		{"Velvet-Anchor-77", "Velvet-Anchor-77", "must differ from the current one"},
		{"Velvet-Anchor-77", "weak", ""},
	} {
		err := s.ChangePassword("bob", c.old, c.new)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if err := s.ChangePassword("nobody", "x", "New-Secret-123"); err == nil {
		t.Error("unknown user")
	}
	if err := s.ChangePassword("bob", "Velvet-Anchor-77", "New-Secret-123"); err != nil {
		t.Fatal(err)
	}
	if s.MustChange("bob") {
		t.Fatal("must-change stays set after the change")
	}
	if _, _, err := s.Login("bob", "Velvet-Anchor-77", "1.1.1.1"); err == nil {
		t.Fatal("old password still works")
	}
	if _, _, err := s.Login("bob", "New-Secret-123", "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
}

func TestLogoutAndGC(t *testing.T) {
	s, now := newStore(t)
	s.Bootstrap("admin", pw)
	a, _, _ := s.Login("admin", pw, "1.1.1.1")
	b, _, _ := s.Login("admin", pw, "1.1.1.1")
	if a == b || a == "" {
		t.Fatal("tokens must be unique")
	}
	s.Logout(a)
	if _, ok := s.Session(a); ok {
		t.Fatal("session survived logout")
	}
	s.Logout("never-existed")
	if _, ok := s.Session(b); !ok {
		t.Fatal("other session ended")
	}
	// keep b alive past the absolute limit by touching it, it must still expire
	for i := 0; i < 30; i++ {
		*now = now.Add(25 * time.Minute)
		if _, ok := s.Session(b); !ok {
			break
		}
	}
	if _, ok := s.Session(b); ok {
		t.Fatal("absolute timeout not enforced")
	}
	// failures are forgotten by GC once the window is over
	s.Login("admin", "wrong", "5.5.5.5")
	if len(s.fails) == 0 {
		t.Fatal("failure not recorded")
	}
	*now = now.Add(failWindow + time.Minute)
	s.GC()
	if len(s.fails) != 0 || len(s.sessions) != 0 {
		t.Fatalf("GC left fails=%d sessions=%d", len(s.fails), len(s.sessions))
	}
}

func TestUnknownUserCostsTheSame(t *testing.T) {
	s, _ := newStore(t)
	s.Bootstrap("admin", pw)
	_, _, e1 := s.Login("admin", "wrong", "1.1.1.1")
	_, _, e2 := s.Login("ghost", "wrong", "1.1.1.2")
	if e1 != ErrBadLogin || e2 != ErrBadLogin {
		t.Fatalf("the error must not reveal whether the user exists: %v %v", e1, e2)
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	s, _ := newStore(t)
	s.Bootstrap("admin", pw)
	s.Create("bob", Viewer, "Velvet-Anchor-77")
	ex := s.Export()
	if len(ex) != 2 {
		t.Fatalf("export: %d", len(ex))
	}
	s2, _ := newStore(t)
	if err := s2.Import(ex); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Login("bob", "Velvet-Anchor-77", "1.1.1.1"); err != nil {
		t.Fatalf("imported account must keep its password: %v", err)
	}
	if err := s2.Import(nil); err == nil {
		t.Error("an import with no admin would lock everyone out")
	}
	if err := s2.Import([]User{{Name: "x", Role: Viewer}}); err == nil {
		t.Error("an import without an admin accepted")
	}
}

func TestThrottleKeys(t *testing.T) {
	s, now := newStore(t)
	for i := 0; i < maxIPFails; i++ {
		if !s.Throttle("1.2.3.4") {
			t.Fatalf("attempt %d blocked too early", i)
		}
	}
	if s.Throttle("1.2.3.4") {
		t.Fatal("never throttled")
	}
	if !s.Throttle("9.9.9.9") {
		t.Fatal("throttle must be per key")
	}
	*now = now.Add(LockFor + time.Minute)
	if !s.Throttle("1.2.3.4") {
		t.Fatal("throttle must expire")
	}
}

func FuzzCheckPassword(f *testing.F) {
	for _, s := range []string{"", "Abcdefgh1234", "passwordpasswordpassword", "\x00\x00", strings.Repeat("a", 5000)} {
		f.Add("admin", s)
	}
	f.Fuzz(func(t *testing.T, user, p string) {
		if CheckPassword(user, p) == nil && len([]rune(p)) < MinPassLen {
			t.Fatalf("%q passed but is shorter than the minimum", p)
		}
	})
}
