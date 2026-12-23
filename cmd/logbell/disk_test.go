package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/archive"
	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Disk guard wired into the program: warn below 20% free; below 5%, delete the oldest file archive first, then the oldest day in the database;
// every deletion alerts (critical) and is audited, so admins know retention has been cut short.
func TestGuardDiskAlertsAuditsAndFreesSpace(t *testing.T) {
	dir := t.TempDir()
	freePct := 15.0
	arch, err := archive.Open(dir, archive.Options{FreeSpace: func(string) (uint64, uint64, error) {
		return uint64(freePct * 1e9), 100e9, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer arch.Close()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	var mu sync.Mutex
	var got []rules.Alert
	smart := correlate.New(func(a rules.Alert) { mu.Lock(); got = append(got, a); mu.Unlock() })
	now := time.Now()

	guardDisk(arch, st, aud, smart, now)
	if len(got) != 1 || got[0].Severity != "warning" || !strings.Contains(got[0].Text, "15.0% free (14.0 GiB)") {
		t.Fatalf("should send one low-space warning: %+v", got)
	}

	// yesterday's archive, a database log from three days ago; 4% left
	os.MkdirAll(filepath.Join(dir, "hosts", "10.0.0.1"), 0o700)
	old := now.AddDate(0, 0, -1).Format("2006-01-02")
	os.WriteFile(filepath.Join(dir, "hosts", "10.0.0.1", old+".log.gz"), []byte("x"), 0o600)
	st.Add(syslog.Parse("<190>Dec  1 10:00:00 sw1 old", "10.0.0.1", now.AddDate(0, 0, -3)))
	st.Flush()
	freePct = 4
	got = nil
	guardDisk(arch, st, aud, smart, now)
	if len(got) != 2 || got[0].Severity != "critical" || !strings.Contains(got[0].Text, "deleted the log archive of "+old) ||
		!strings.Contains(got[1].Text, "were deleted from the database") {
		t.Fatalf("should delete the archive first, then the oldest database logs, alerting once each: %+v", got)
	}
	var acts []string
	for _, e := range aud.Recent(10) {
		acts = append(acts, e.Action)
	}
	if j := strings.Join(acts, ","); !strings.Contains(j, "disk nearly full, deleted the oldest log archive") || !strings.Contains(j, "disk nearly full, deleted the oldest segment of database logs") {
		t.Fatalf("deletions must be audited: %v", acts)
	}
	// nothing left to delete: no repeated alerts
	got = nil
	guardDisk(arch, st, aud, smart, now)
	if len(got) != 0 {
		t.Fatalf("must not spam when nothing can be deleted: %+v", got)
	}
	if humanBytes(500<<20) != "500 MiB" || humanBytes(10<<10) != "10 KiB" {
		t.Fatal(humanBytes(500<<20), humanBytes(10<<10))
	}
}

// The old-archive check in the upgrade test must itself be reliable: a legacy .log compressed to .log.gz counts as kept; a missing line must be reported.
func TestArchiveMissingDetectsLostLines(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(before, "10.0.0.1"), 0o700)
	os.MkdirAll(filepath.Join(after, "10.0.0.1"), 0o700)
	os.WriteFile(filepath.Join(before, "10.0.0.1", "2026-12-09.log"), []byte("a\nb\n"), 0o600)
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte("a\nb\n"))
	z.Close()
	os.WriteFile(filepath.Join(after, "10.0.0.1", "2026-12-09.log.gz"), buf.Bytes(), 0o600)
	if e := archiveMissing(before, after); len(e) != 0 {
		t.Fatalf("identical content after compression counts as kept: %v", e)
	}
	os.WriteFile(filepath.Join(after, "10.0.0.1", "2026-12-09.log.gz"), []byte("garbage"), 0o600)
	if e := archiveMissing(before, after); len(e) != 1 {
		t.Fatalf("lost content must be reported: %v", e)
	}
}
