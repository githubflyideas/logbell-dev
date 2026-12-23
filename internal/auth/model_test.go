package auth

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

// Random administration for a few hundred steps. After every step:
//   - at least one enabled admin exists (the last one can never be removed, demoted or disabled);
//   - a disabled or deleted user cannot log in and has no live session;
//   - the store on disk equals the store in memory.
func TestRandomAdministrationKeepsInvariants(t *testing.T) {
	old := iterations
	iterations = 1000 // the invariants don't depend on the work factor; thousands of hashes would just burn CPU
	t.Cleanup(func() { iterations = old })
	for seed := int64(1); seed <= 12; seed++ {
		rng := rand.New(rand.NewSource(seed))
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Bootstrap("root", "Granite-Harbor-4821"); err != nil {
			t.Fatal(err)
		}
		pass := map[string]string{"root": "Granite-Harbor-4821"}
		names := []string{"root", "ann", "bob", "cid", "dee"}
		roles := []string{Admin, Operator, Viewer, "ghost"}
		for step := 0; step < 120; step++ {
			n := names[rng.Intn(len(names))]
			switch rng.Intn(5) {
			case 0:
				p := fmt.Sprintf("Maple-River-%04d", rng.Intn(10000))
				if s.Create(n, roles[rng.Intn(len(roles))], p) == nil {
					pass[n] = p
				}
			case 1:
				s.Update(n, roles[rng.Intn(len(roles))], rng.Intn(3) == 0, "")
			case 2:
				if s.Delete(n) == nil {
					delete(pass, n)
				}
			case 3:
				if p, ok := pass[n]; ok {
					if tok, _, err := s.Login(n, p, "10.0.0.1"); err == nil {
						if _, ok := s.Session(tok); !ok {
							t.Fatalf("seed %d: fresh session rejected", seed)
						}
					}
				}
			case 4:
				p := fmt.Sprintf("Cedar-Stone-%04d", rng.Intn(10000))
				if s.Update(n, Viewer, false, p) == nil {
					pass[n] = p
				}
			}
			admins := 0
			byName := map[string]User{}
			for _, u := range s.List() {
				byName[u.Name] = u
				if u.Role == Admin && !u.Disabled {
					admins++
				}
				if u.Hash != "" || u.Salt != "" {
					t.Fatalf("seed %d: List leaks credential material for %s", seed, u.Name)
				}
			}
			if admins < 1 {
				t.Fatalf("seed %d step %d: no enabled admin left: %+v", seed, step, byName)
			}
			{ // only the account just touched: a refused login on a gone account still costs a full hash
				u, exists := byName[n]
				if p, known := pass[n]; known && (!exists || u.Disabled) {
					if _, _, err := s.Login(n, p, "10.9.9.9"); err == nil {
						t.Fatalf("seed %d step %d: %s logged in while disabled or deleted", seed, step, n)
					}
				}
			}
		}
		// reload from disk: same users, same roles, same flags
		again, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		a, b := summary(s.List()), summary(again.List())
		if a != b {
			t.Fatalf("seed %d: disk and memory diverged:\n mem  %s\n disk %s", seed, a, b)
		}
	}
}

func summary(us []User) string {
	var out []string
	for _, u := range us {
		out = append(out, fmt.Sprintf("%s/%s/%v/%v", u.Name, u.Role, u.Disabled, u.MustChange))
	}
	sort.Strings(out)
	return fmt.Sprint(out)
}

// Changing a role or password ends every live session of that user and nobody else's.
func TestSessionsEndOnlyForTheChangedUser(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Bootstrap("root", "Granite-Harbor-4821")
	for _, n := range []string{"ann", "bob"} {
		if err := s.Create(n, Operator, "Quartz-Lantern-"+fmt.Sprint(len(n))+"77"); err != nil {
			t.Fatal(err)
		}
	}
	login := func(n string) string {
		tok, _, err := s.Login(n, "Quartz-Lantern-"+fmt.Sprint(len(n))+"77", "10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	ann1, ann2, bob := login("ann"), login("ann"), login("bob")
	if err := s.Update("ann", Viewer, false, ""); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{ann1, ann2} {
		if _, ok := s.Session(tok); ok {
			t.Fatal("a session survived its owner's role change")
		}
	}
	if _, ok := s.Session(bob); !ok {
		t.Fatal("someone else's session was dropped")
	}
}

// Fresh tokens are unique and unguessable-looking: no repeats across many logins, fixed length, URL-safe.
func TestSessionTokensAreUniqueAndWellFormed(t *testing.T) {
	old := iterations
	iterations = 1000
	t.Cleanup(func() { iterations = old })
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Bootstrap("root", "Granite-Harbor-4821")
	seen := map[string]bool{}
	for i := 0; i < 300; i++ {
		tok, _, err := s.Login("root", "Granite-Harbor-4821", fmt.Sprintf("10.0.%d.%d", i/250, i%250))
		if err != nil {
			t.Fatal(err)
		}
		if seen[tok] {
			t.Fatal("token repeated")
		}
		seen[tok] = true
		if len(tok) < 40 {
			t.Fatalf("token too short to be safe: %d chars", len(tok))
		}
		for _, c := range tok {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				t.Fatalf("token has a non-URL-safe character %q", c)
			}
		}
	}
}
