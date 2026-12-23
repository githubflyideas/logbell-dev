package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// TestCrashMidWriteLosesNothingCommitted kills a process that is writing logs,
// alerts and audit entries (SIGKILL on Unix, TerminateProcess on Windows: no
// deferred code, no clean close) at several points, then reopens the data
// directory. Everything the child reported as written must be there, the
// database must open, and the audit hash chain must verify. The child is this
// test binary, run as TestCrashWriterChild.
func TestCrashMidWriteLosesNothingCommitted(t *testing.T) {
	if testing.Short() {
		t.Skip("starts child processes")
	}
	dir := t.TempDir()
	logs, alerts, audits := 0, 0, int64(0)
	for round, stopAfter := range []int{1, 7, 23, 3, 30} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCrashWriterChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), "LOGBELL_CRASH_DIR="+dir, "LOGBELL_CRASH_ROUND="+strconv.Itoa(round))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(out)
		seen := 0
		for seen < stopAfter && sc.Scan() {
			if sc.Text() == "committed" {
				seen++
			}
		}
		if seen < stopAfter {
			_ = cmd.Process.Kill() // the child already stopped; the failure below says why
			t.Fatalf("round %d: child stopped after %d batches: %v", round, seen, sc.Err())
		}
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait() // "signal: killed" is the expected result
		logs += seen * crashBatch
		alerts += seen
		audits += int64(seen)

		st, err := store.Open(dir, 0)
		if err != nil {
			t.Fatalf("round %d: reopen after kill: %v", round, err)
		}
		gotLogs, err := st.QueryLogs(context.Background(), store.LogQuery{Text: "crash-test", MaxSev: -1, Limit: 5000})
		if err != nil {
			t.Fatal(err)
		}
		if len(gotLogs) < logs {
			t.Fatalf("round %d: %d logs after kill, but %d were reported written", round, len(gotLogs), logs)
		}
		gotAlerts, err := st.QueryAlerts(context.Background(), store.AlertQuery{Text: "crash-test", Limit: 5000})
		if err != nil {
			t.Fatal(err)
		}
		if len(gotAlerts) < alerts {
			t.Fatalf("round %d: %d alerts after kill, but %d were reported written", round, len(gotAlerts), alerts)
		}
		logs, alerts = len(gotLogs), len(gotAlerts) // a batch in flight may or may not have landed; both are fine
		if ok, detail := st.Health(); !ok {
			t.Fatalf("round %d: storage unhealthy after reopen: %s", round, detail)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		aud, err := audit.Open(dir)
		if err != nil {
			t.Fatalf("round %d: reopen audit log: %v", round, err)
		}
		// Count audit entries on their own: a batch killed after its alert but
		// before its audit entry leaves one more alert than audit entries, and
		// that is fine; what was reported committed must all be there.
		r := aud.Verify()
		if !r.OK || r.Count < audits {
			t.Fatalf("round %d: audit chain after kill: %+v (want at least %d entries)", round, r, audits)
		}
		audits = r.Count
		if err := aud.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

const crashBatch = 20

// TestCrashWriterChild is the writer that TestCrashMidWriteLosesNothingCommitted
// kills. It does nothing unless that test started it.
func TestCrashWriterChild(t *testing.T) {
	dir := os.Getenv("LOGBELL_CRASH_DIR")
	if dir == "" {
		t.Skip("only run as a child of TestCrashMidWriteLosesNothingCommitted")
	}
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	round := os.Getenv("LOGBELL_CRASH_ROUND")
	deadline := time.Now().Add(2 * time.Minute) // never outlive a parent that died
	for i := 0; time.Now().Before(deadline); i++ {
		now := time.Now()
		for j := 0; j < crashBatch; j++ {
			text := fmt.Sprintf("crash-test r%s b%d m%d", round, i, j)
			st.Add(syslog.Message{Received: now, Time: now, Source: "192.0.2.1", Host: "sw1", Severity: 5, Level: "notice", Message: text, Raw: text})
		}
		st.Flush()
		st.AddAlert(rules.Alert{Time: now, Rule: "crash-test", Key: fmt.Sprintf("r%s-%d", round, i), Severity: "warning", Text: "crash-test alert"})
		aud.Add("system", "", "crash-test", fmt.Sprintf("r%s-%d", round, i), "ok", "")
		if ok, detail := st.Health(); !ok {
			t.Fatalf("write failed: %s", detail)
		}
		fmt.Println("committed")
	}
}
