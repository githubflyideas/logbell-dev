package syslog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// tailLab is a watched directory with a tailer that can be restarted.
type tailLab struct {
	t        *testing.T
	dir      string
	patterns []string
	mu       sync.Mutex
	got      []string
	pipe     *Pipeline
	ft       *FileTailer
}

func newTailLab(t *testing.T) *tailLab {
	l := &tailLab{t: t, dir: filepath.Join(t.TempDir(), "logs")}
	if err := os.Mkdir(l.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(l.dir); err != nil {
		t.Fatal(err)
	} else if _, ok := fileIdentity(fi); !ok {
		t.Skip("file identity unavailable")
	}
	l.patterns = []string{l.dir}
	l.start()
	return l
}

func (l *tailLab) start() {
	l.pipe = NewPipeline(func(m Message) {
		l.mu.Lock()
		l.got = append(l.got, m.Message)
		l.mu.Unlock()
	})
	l.ft = NewFileTailer(l.pipe, filepath.Join(filepath.Dir(l.dir), "offsets.json"))
	l.ft.Reload(true, l.patterns)
}

func (l *tailLab) stop() { l.ft.saveStateIfDirty(); l.pipe.Close() }

func (l *tailLab) add(name string, lines ...string) {
	l.t.Helper()
	f, err := os.OpenFile(filepath.Join(l.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		l.t.Fatal(err)
	}
	for _, s := range lines {
		if _, err := f.WriteString("<189>Dec 10 10:00:00 sw1 " + s + "\n"); err != nil {
			l.t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		l.t.Fatal(err)
	}
}

func (l *tailLab) rename(from, to string) {
	l.t.Helper()
	if err := os.Rename(filepath.Join(l.dir, from), filepath.Join(l.dir, to)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *tailLab) scan() { l.ft.scanOnce(context.Background()) }

// expect stops the tailer and compares everything read since the last call, in any order.
func (l *tailLab) expect(what string, want ...string) {
	l.t.Helper()
	l.stop()
	count := map[string]int{}
	for _, s := range l.got {
		count[s]++
	}
	for _, s := range want {
		count[s]--
	}
	for s, n := range count {
		if n != 0 {
			l.t.Errorf("%s: %q read %+d times too often; got %q", what, s, n, l.got)
		}
	}
	l.got = nil
	l.start()
}

// A device that logs for the first time while Logbell is being upgraded gets its own new file.
// The scan after the start used to skip to the end of it.
func TestFilesCreatedWhileStoppedAreReadFromTheStart(t *testing.T) {
	l := newTailLab(t)
	l.add("sw1.log", "old")
	l.scan()
	l.expect("existing files start at the end")
	l.add("sw1.log", "one")
	l.add("sw2.log", "two", "three")
	l.scan()
	l.expect("after a restart", "one", "two", "three")

	// Other paths, or watching that was switched off meanwhile: existing files start at the end again.
	l.add("sw3.log", "unwanted")
	l.ft.Reload(false, l.patterns)
	l.ft.Reload(true, l.patterns)
	l.scan()
	l.expect("after switching off and on")
	other := filepath.Join(filepath.Dir(l.dir), "more")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "x.log"), []byte("history\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.patterns = append(l.patterns, other)
	l.ft.Reload(true, l.patterns)
	l.scan()
	l.expect("after adding a path")
}

// With a whole directory watched, a rotated file matches as well and used to be read again from its start.
func TestRotatedFilesAreNotReadTwice(t *testing.T) {
	l := newTailLab(t)
	l.scan()
	l.add("a.log", "1")
	l.scan()
	l.add("a.log", "2")
	l.rename("a.log", "a.log-20261225") // logrotate with dateext
	l.add("a.log", "3")
	l.scan()
	l.scan()
	l.expect("dateext", "1", "2", "3")

	l.rename("a.log", "a.log.1") // numbered, several rounds, without a scan in between and across restarts
	l.add("a.log", "4")
	l.scan()
	l.rename("a.log.1", "a.log.2")
	l.rename("a.log", "a.log.1")
	l.add("a.log", "5")
	l.expect("numbered", "4")
	l.rename("a.log.2", "a.log.3")
	l.rename("a.log.1", "a.log.2")
	l.rename("a.log", "a.log.1")
	l.add("a.log", "6")
	l.scan()
	l.scan()
	l.expect("numbered, after a restart", "5", "6")
}

// A new file can get the identity of one that was deleted. It must be read whole all the same.
func TestReusedFileIdentityIsANewFile(t *testing.T) {
	l := newTailLab(t)
	l.scan()
	l.add("a.log.7", "old")
	l.scan()
	l.rename("a.log.7", "a.log") // as if a.log.7 was deleted and a.log created with the same identity
	l.add("a.log", "new")
	l.scan()
	l.expect("identity reused", "old", "old", "new")
}

func TestRotatedName(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"a.log", "a.log.1", true}, {"a.log.1", "a.log.2", true}, {"a.log.9", "a.log.10", true},
		{"a.log", "a.log-20261225", true}, {"a.log", "a-20261225.log", true}, {"messages", "messages-20261225", true},
		{"a.log.7", "a.log", false}, {"a.log", "a.log", false}, {"a.log", "b.log.1", false},
		{"10.0.0.1.log", "10.0.0.10.log", false}, {"2026-12-24.log", "2026-12-25.log", false},
		{"a.log", "a.logs", false}, {"a.log", "a.log.old", false},
	} {
		if got := rotatedName(c.from, c.to); got != c.want {
			t.Errorf("%s to %s: %v, want %v", c.from, c.to, got, c.want)
		}
	}
}

func TestPatternsAreSavedWithTheOffsets(t *testing.T) {
	l := newTailLab(t)
	l.add("a.log", "x")
	l.scan()
	l.stop()
	b, err := os.ReadFile(l.ft.statePath)
	if err != nil || !strings.Contains(string(b), `"patterns":["`) {
		t.Fatalf("%s %v", b, err)
	}
	// State written by an earlier version has no patterns: existing files start at the end, as they did then.
	old := `{"files":{}}`
	if err := os.WriteFile(l.ft.statePath, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	l.start()
	l.scan()
	l.expect("first start after an upgrade")
	if l.ft.Status().LastError != "" || time.Since(l.ft.Status().LastRead) < 0 {
		t.Fatalf("%+v", l.ft.Status())
	}
}
