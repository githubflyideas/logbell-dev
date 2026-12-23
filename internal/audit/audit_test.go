package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainAndTamper(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Add("admin", "1.2.3.4", "login", "", "ok", "")
	l.Add("admin", "1.2.3.4", "rules.update", "Port down", "ok", "")
	l.Add("bob", "1.2.3.5", "login", "", "fail", "")
	if r := l.Verify(); !r.OK || r.Count != 3 {
		t.Fatalf("should be complete: %+v", r)
	}
	l.Close()
	// Reopening continues appending
	l, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Add("admin", "1.2.3.4", "logout", "", "ok", "")
	if r := l.Verify(); !r.OK || r.Count != 4 {
		t.Fatalf("should be complete after reopening: %+v", r)
	}
	l.Close()
	// Tamper with record 2
	p := filepath.Join(dir, "audit.jsonl")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "rules.update", "rules.view", 1)), 0o600)
	bad, err := Open(dir)
	if err == nil || !strings.Contains(err.Error(), "record 2") {
		t.Fatalf("should detect that entry 2 was altered: %v", err)
	}
	bad.Close() // on Windows an open file keeps the temp dir from being removed
	// Delete line 1
	lines := strings.SplitN(string(b), "\n", 2)
	os.WriteFile(p, []byte(lines[1]), 0o600)
	bad, err = Open(dir)
	if err == nil {
		t.Fatal("should detect the deleted record")
	}
	bad.Close()
}

func TestWriteErrorReported(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := l.WriteHealth(); !ok {
		t.Fatal("should be intact initially")
	}
	l.f.Close() // simulate a disk fault: later writes fail
	l.Add("u", "1.1.1.1", "act", "", "ok", "")
	if ok, d := l.WriteHealth(); ok || d == "" {
		t.Fatal("a write failure must be reported")
	}
}
