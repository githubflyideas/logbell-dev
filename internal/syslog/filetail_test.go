package syslog

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFileTailMultiDirAndSkipCompressed(t *testing.T) {
	dir := t.TempDir()
	d1 := filepath.Join(dir, "10.0.0.1")
	d2 := filepath.Join(dir, "core-sw2", "2026")
	if err := os.MkdirAll(d1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(d2, 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(d1, "messages.log")
	f2 := filepath.Join(d2, "syslog.log")
	fGz := filepath.Join(d1, "old.log.gz")
	fSum := filepath.Join(d1, "SHA256SUMS")
	for _, f := range []string{f1, f2, fGz, fSum} {
		if err := os.WriteFile(f, []byte("init\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	files, errMsg := expandPatterns([]string{filepath.Join(dir, "**", "*.log")})
	if errMsg != "" {
		t.Fatalf("unexpected err: %s", errMsg)
	}
	if len(files) != 2 || files[0] != f1 || files[1] != f2 {
		t.Fatalf("got files=%v, want [%s %s]", files, f1, f2)
	}
}

func TestFileTailSourceFromPath(t *testing.T) {
	cases := map[string]string{
		"/var/log/remote/10.1.2.3/2026-12-14.log": "10.1.2.3",
		"/var/log/net/core-sw1/messages.log":      "core-sw1",
		"/var/log/rsyslog/edge-fw1.log":           "edge-fw1",
		"/var/log/rsyslog/10.1.2.3.log.1":         "10.1.2.3",
		"/var/log/rsyslog/edge-fw1.log.1":         "edge-fw1",
		"/var/log/rsyslog/10.1.2.3.1":             "10.1.2.3",
		"/var/log/rsyslog/messages.1":             "messages",
	}
	for path, want := range cases {
		if got := sourceFromPath(path); got != want {
			t.Errorf("sourceFromPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestFileTailLifecycleAndLogrotate(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "10.10.1.5")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(sub, "switch.log")
	// history logs present before startup are skipped on first start (start at EOF)
	if err := os.WriteFile(logFile, []byte("<189>Dec 10 10:00:00 sw1 %SYS-5-OLD: historical line\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []Message
	pipe := NewPipeline(func(m Message) {
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	})
	defer pipe.Close()

	stateFile := filepath.Join(dir, "state.json")
	ft := NewFileTailer(pipe, stateFile)
	ft.pollEvery = 20 * time.Millisecond
	ft.Reload(true, []string{filepath.Join(dir, "**", "*.log")})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ft.Run(ctx)
		close(done)
	}()

	waitFor := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(got)
			mu.Unlock()
			if n >= want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		t.Fatalf("got %d messages, want >= %d: %+v", len(got), want, got)
	}

	// wait for the first scan to finish
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	if len(got) != 0 {
		t.Fatalf("startup should skip historical lines, got %d", len(got))
	}
	mu.Unlock()

	// 1. append a new log
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("<189>Dec 10 10:00:01 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down\n")
	_ = f.Close()
	waitFor(1)

	// 2. new file (simulating a new day or a new device coming online): read from byte 0
	newFile := filepath.Join(dir, "10.10.1.6", "2026-12-15.log")
	if err := os.MkdirAll(filepath.Dir(newFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte("<189>Dec 10 10:00:02 sw2 %SYS-5-RELOAD: Reload requested by admin.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(2)

	// 3. copytruncate rotation: shorter new content after truncation
	if err := os.WriteFile(logFile, []byte("<189>Dec 10 10:00:03 sw1 %SYS-5-CONFIG_I: Configured from console\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(3)

	// 4. rename + create rotation: inode changes
	_ = os.Rename(logFile, logFile+".1")
	if err := os.WriteFile(logFile, []byte("<187>Dec 10 10:00:04 sw1 %TRANSCEIVER-3-NOT_COMPATIBLE: Transceiver module in Gi1/0/1 is not compatible\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(4)

	// stop and verify state is flushed + resume from offset after restart
	cancel()
	<-done

	ft2 := NewFileTailer(pipe, stateFile)
	ft2.pollEvery = 20 * time.Millisecond
	ft2.Reload(true, []string{filepath.Join(dir, "**", "*.log")})
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		ft2.Run(ctx2)
		close(done2)
	}()

	// lines written while stopped are read on catch-up, without re-reading old lines
	f2, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString("<189>Dec 10 10:00:05 sw1 %BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down\n")
	_ = f2.Close()
	waitFor(5)

	cancel2()
	<-done2

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 5 {
		t.Fatalf("got %d messages, want exactly 5", len(got))
	}
	if got[0].Input != "file" || got[0].Source != "10.10.1.5" {
		t.Fatalf("unexpected metadata: %+v", got[0])
	}
}

func TestFileTailLargeLineNoStall(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "huge.log")
	payload := make([]byte, 9<<20)
	for i := range payload {
		payload[i] = 'a'
	}
	payload = append(payload, '\n')
	payload = append(payload, []byte("<189>Dec 10 10:00:05 sw1 %SYS-5-RELOAD: after huge line\n")...)
	if err := os.WriteFile(logFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []Message
	pipe := NewPipeline(func(m Message) {
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	})
	ft := NewFileTailer(pipe, filepath.Join(dir, "state.json"))
	// First call: 8MB chunk without newline -> must advance offset cleanly instead of stalling.
	n1, err := ft.tailFile(context.Background(), logFile, false, time.Now())
	if err != nil {
		t.Fatalf("tailFile 1: %v", err)
	}
	// Second call: reads remaining 1MB + newline + normal line.
	n2, err := ft.tailFile(context.Background(), logFile, false, time.Now())
	if err != nil {
		t.Fatalf("tailFile 2: %v", err)
	}
	if n1+n2 == 0 {
		t.Fatalf("expected lines to be processed, got n1=%d n2=%d", n1, n2)
	}
	ft.mu.Lock()
	st := ft.state.Files[logFile]
	ft.mu.Unlock()
	if st.Offset != int64(len(payload)) {
		t.Fatalf("expected offset to reach EOF (%d), got %+v", len(payload), st)
	}
	pipe.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || ft.Status().Oversized != 1 {
		t.Fatalf("expected only the normal line after skipping one oversized record, got %d (oversized=%d)", len(got), ft.Status().Oversized)
	}
}
