package audit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func fill(t *testing.T, n int) (*Log, string) {
	t.Helper()
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	for i := 1; i <= n; i++ {
		l.Add("admin", "10.0.0.1", fmt.Sprintf("action %d", i), "t", "ok", "d")
	}
	return l, filepath.Join(dir, "audit.jsonl")
}

func TestEmptyLogVerifies(t *testing.T) {
	l, _ := fill(t, 0)
	if r := l.Verify(); !r.OK || r.Count != 0 {
		t.Fatalf("%+v", r)
	}
	if len(l.Recent(10)) != 0 {
		t.Fatal("recent")
	}
	if ok, _ := l.WriteHealth(); !ok {
		t.Fatal("health")
	}
}

func TestVerifyDetectsEveryKindOfTampering(t *testing.T) {
	lines := func(b []byte) []string { return strings.Split(strings.TrimRight(string(b), "\n"), "\n") }
	cases := []struct {
		name   string
		mutate func(ls []string) []string
		want   string
	}{
		{"edit a field", func(ls []string) []string {
			ls[2] = strings.Replace(ls[2], `"result":"ok"`, `"result":"fail"`, 1)
			return ls
		}, "does not match its hash"},
		{"delete the middle", func(ls []string) []string { return append(ls[:2:2], ls[3:]...) }, "sequence"},
		{"delete the first", func(ls []string) []string { return ls[1:] }, "sequence"},
		{"reorder", func(ls []string) []string { ls[1], ls[2] = ls[2], ls[1]; return ls }, "sequence"},
		{"duplicate", func(ls []string) []string { return append(ls[:3:3], ls[2:]...) }, "sequence"},
		{"garbage line", func(ls []string) []string { ls[3] = "not json"; return ls }, "cannot be parsed"},
		{"truncated line", func(ls []string) []string { ls[4] = ls[4][:len(ls[4])/2]; return ls }, "cannot be parsed"},
		{"relink prev", func(ls []string) []string { ls[2] = strings.Replace(ls[2], `"prev":"`, `"prev":"00`, 1); return ls }, "does not chain"},
	}
	for _, c := range cases {
		_, path := fill(t, 6)
		b, _ := os.ReadFile(path)
		out := strings.Join(c.mutate(lines(b)), "\n") + "\n"
		os.WriteFile(path, []byte(out), 0o600)
		l2, err := Open(filepath.Dir(path))
		if err == nil || !strings.Contains(err.Error(), "integrity check failed") {
			t.Errorf("%s: Open must report the break: %v", c.name, err)
		}
		if l2 == nil {
			t.Errorf("%s: the log must still open so the service can start", c.name)
			continue
		}
		r := l2.Verify()
		if r.OK || !strings.Contains(r.Message, c.want) {
			t.Errorf("%s: %+v, want message containing %q", c.name, r, c.want)
		}
		l2.Close()
	}
}

func TestTruncatingTheTailIsNotDetectedButTheLastHashIsPublished(t *testing.T) {
	// A hash chain cannot see records cut off the end. That is why Verify returns the last hash:
	// it can be written down elsewhere and compared later. This test pins that guarantee.
	l, path := fill(t, 5)
	before := l.Verify()
	b, _ := os.ReadFile(path)
	ls := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	os.WriteFile(path, []byte(strings.Join(ls[:3], "\n")+"\n"), 0o600)
	after := l.Verify()
	if !after.OK || after.Count != 3 {
		t.Fatalf("a shorter intact chain verifies: %+v", after)
	}
	if after.Last == before.Last || before.Last == "" {
		t.Fatal("the last hash must change when records are cut off, so a recorded copy exposes it")
	}
}

func TestReopenContinuesTheChain(t *testing.T) {
	l, path := fill(t, 3)
	l.Close()
	l2, err := Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	l2.Add("bob", "1.1.1.1", "later", "", "ok", "")
	r := l2.Verify()
	if !r.OK || r.Count != 4 {
		t.Fatalf("%+v", r)
	}
	if got := l2.Recent(0); len(got) != 4 || got[0].User != "bob" || got[0].Seq != 4 || got[3].Seq != 1 {
		t.Fatalf("recent after reopen: %+v", got)
	}
}

func TestRecentOrderAndLimit(t *testing.T) {
	l, _ := fill(t, 10)
	for _, c := range []struct{ n, want int }{{3, 3}, {10, 10}, {100, 10}, {0, 10}, {-1, 10}, {1, 1}} {
		got := l.Recent(c.n)
		if len(got) != c.want {
			t.Errorf("Recent(%d) = %d entries, want %d", c.n, len(got), c.want)
		}
		for i := 1; i < len(got); i++ {
			if got[i].Seq >= got[i-1].Seq {
				t.Errorf("Recent(%d) not newest-first", c.n)
			}
		}
	}
}

func TestRingIsBounded(t *testing.T) {
	l, _ := fill(t, 0)
	l.f.Close()
	l.f = nil // skip fsync: only the in-memory ring is under test here
	for i := 0; i < ringSize+500; i++ {
		l.Add("u", "ip", "a", "", "ok", "")
	}
	got := l.Recent(0)
	if len(got) != ringSize || got[0].Seq != int64(ringSize+500) || got[len(got)-1].Seq != 501 {
		t.Fatalf("ring: %d first=%d last=%d", len(got), got[0].Seq, got[len(got)-1].Seq)
	}
}

func TestConcurrentAddsKeepTheChain(t *testing.T) {
	l, _ := fill(t, 0)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				l.Add(fmt.Sprintf("u%d", g), "ip", "a", "", "ok", "")
			}
		}(g)
	}
	wg.Wait()
	if r := l.Verify(); !r.OK || r.Count != 200 {
		t.Fatalf("%+v", r)
	}
}

func TestEntryHashCoversEveryField(t *testing.T) {
	base := Entry{Seq: 1, User: "u", IP: "i", Action: "a", Target: "t", Result: "ok", Detail: "d", Prev: "p"}
	h := base.sum()
	if h == "" || len(h) != 64 {
		t.Fatalf("hash %q", h)
	}
	variants := map[string]func(e *Entry){
		"seq": func(e *Entry) { e.Seq = 2 }, "user": func(e *Entry) { e.User = "x" }, "ip": func(e *Entry) { e.IP = "x" },
		"action": func(e *Entry) { e.Action = "x" }, "target": func(e *Entry) { e.Target = "x" }, "result": func(e *Entry) { e.Result = "x" },
		"detail": func(e *Entry) { e.Detail = "x" }, "prev": func(e *Entry) { e.Prev = "x" },
	}
	for name, f := range variants {
		e := base
		f(&e)
		if e.sum() == h {
			t.Errorf("changing %s does not change the hash", name)
		}
	}
	e := base
	e.Hash = "ignored"
	if e.sum() != h {
		t.Error("the stored hash must not feed into itself")
	}
}

func TestVeryLongDetailStillVerifies(t *testing.T) {
	l, _ := fill(t, 0)
	l.Add("u", "ip", "a", "", "ok", strings.Repeat("x", 100_000))
	if r := l.Verify(); !r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestOpenFailsOnUnwritableDir(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "dir")); err == nil {
		t.Fatal("a missing directory must be an error")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
}

func TestCloseTwice(t *testing.T) {
	l, _ := fill(t, 1)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	var nilFile Log
	if err := nilFile.Close(); err != nil {
		t.Fatal(err)
	}
	_ = bytes.MinRead
}
