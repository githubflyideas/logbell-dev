package syslog

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Model cancellation between scanOnce's context check and the first enqueue.
func TestReviewCancelThenResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "switch.log")
	state := filepath.Join(dir, "offsets.json")
	if err := os.WriteFile(path, []byte("first\nsecond\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(func(Message) {})
	defer p.Close()
	ft := NewFileTailer(p, state)
	ft.state.Files[path] = fileOffset{LastSeen: time.Now()}
	ft.dirty = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := ft.tailFile(ctx, path, false, time.Now())
	if err != nil || n != 0 {
		t.Fatalf("cancel: n=%d err=%v", n, err)
	}
	ft.saveStateIfDirty()
	next := NewFileTailer(p, state)
	n, err = next.tailFile(context.Background(), path, true, time.Now())
	if err != nil || n != 2 {
		t.Fatalf("resume: want 2 lines, got %d err=%v", n, err)
	}
}

func TestReviewFailedCheckpointNeedsRetry(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ft := NewFileTailer(nil, "")
	ft.statePath = filepath.Join(blocker, "state.json")
	ft.dirty = true
	ft.saveStateIfDirty()
	if !ft.dirty || ft.Status().LastError == "" {
		t.Fatal("failed checkpoint must remain pending and expose an error")
	}
	ft.statePath = filepath.Join(dir, "valid.json")
	ft.saveStateIfDirty()
	if ft.dirty || ft.Status().LastError != "" {
		t.Fatal("successful retry must clear checkpoint error")
	}
}

func TestReviewRotationTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "switch.log")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("A\n")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fileIdentity(fi); !ok {
		t.Skip("file identity unavailable")
	}
	ft := NewFileTailer(nil, "")
	ft.Reload(true, []string{path})
	ctx := context.Background()
	ft.scanOnce(ctx)
	write("A\nB\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write("C\n")
	ft.scanOnce(ctx)
	ft.scanOnce(ctx)
	if got := ft.Status().Lines; got != 2 {
		t.Fatalf("want B and C exactly once, got %d lines", got)
	}
}

func TestReviewCorruptCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	ft := NewFileTailer(nil, path)
	ft.Reload(true, []string{path})
	ft.scanOnce(context.Background())
	if ft.Status().LastError == "" || ft.dirty {
		t.Fatal("corrupt checkpoint must pause scanning and report failure")
	}
}
