package archive

// Acceptance tests (written before the implementation): write originals live to files by device, replacing rsyslog centralized collection.
//   - layout hosts/<source IP>/<YYYY-MM-DD>.log, one entry per line: receive time, source IP, original; newlines in the original are escaped, one entry is always one line;
//   - after its day it compresses to .log.gz (zcat / zgrep read it directly) and records the SHA-256 in hosts/SHA256SUMS, proving the archive was not altered;
//   - after restart, leftover old-date .log files are compressed on catch-up;
//   - directory names use only the source IP; nothing a device sends can make a file land outside the hosts directory;
//   - disk free below 20% alerts once, back above 25% reports recovery; below 5% deletes the oldest day (never today) until back above 5%.

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

var loc = time.FixedZone("CST", 8*3600)

func day(d, h int) time.Time { return time.Date(2026, 12, d, h, 30, 5, 123e6, loc) }

func msg(src, raw string, at time.Time) syslog.Message {
	return syslog.Message{Source: src, Raw: raw, Received: at}
}

func open(t *testing.T, dir string, now *time.Time) *Writer {
	t.Helper()
	w, err := Open(dir, Options{Now: func() time.Time { return *now }, Location: loc})
	if err != nil {
		t.Fatal(err)
	}
	w.keep = 256 // several tests use more devices than this, to cover opening and closing on every flush
	t.Cleanup(func() { w.Close() })
	return w
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gunzip(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sum(t *testing.T, path string) string {
	h := sha256.Sum256([]byte(read(t, path)))
	return hex.EncodeToString(h[:])
}

func TestLinesGoToOneFilePerDevicePerDay(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "<187>Dec  9 10:30:05 SW1 %LINK-3-UPDOWN: Gi1/0/1 down", day(9, 10)))
	w.Write(msg("10.0.0.2", "<190>Dec  9 10:30:05 SW2 hello", day(9, 10)))
	w.Write(msg("10.0.0.1", "line one\nline two\r\n", day(9, 10)))
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	got := read(t, filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log"))
	want := "2026-12-09T10:30:05.123+08:00 10.0.0.1 <187>Dec  9 10:30:05 SW1 %LINK-3-UPDOWN: Gi1/0/1 down\n" +
		"2026-12-09T10:30:05.123+08:00 10.0.0.1 line one\\nline two\\r\\n\n"
	if got != want {
		t.Fatalf("10.0.0.1 file:\n%q\nwant:\n%q", got, want)
	}
	if got := read(t, filepath.Join(dir, "hosts", "10.0.0.2", "2026-12-09.log")); !strings.HasSuffix(got, " 10.0.0.2 <190>Dec  9 10:30:05 SW2 hello\n") {
		t.Fatalf("10.0.0.2 file: %q", got)
	}
	if st := w.Stats(); st.Lines != 3 || st.Errors != 0 {
		t.Fatalf("statistics: %+v", st)
	}
}

func TestYesterdayIsCompressedAndChecksummed(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 23)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "day nine", day(9, 23)))
	w.Flush()
	now = day(10, 0)
	w.Write(msg("10.0.0.1", "day ten", day(10, 0)))
	w.Flush()
	w.Wait() // compression runs in the background

	h := filepath.Join(dir, "hosts", "10.0.0.1")
	if _, err := os.Stat(filepath.Join(h, "2026-12-09.log")); !os.IsNotExist(err) {
		t.Fatalf("yesterday's .log must be deleted after compression: %v", err)
	}
	gz := filepath.Join(h, "2026-12-09.log.gz")
	if got := gunzip(t, gz); !strings.HasSuffix(got, " 10.0.0.1 day nine\n") {
		t.Fatalf("compressed content: %q", got)
	}
	sums := read(t, filepath.Join(dir, "hosts", "SHA256SUMS"))
	if want := sum(t, gz) + "  10.0.0.1/2026-12-09.log.gz\n"; !strings.Contains(sums, want) {
		t.Fatalf("SHA256SUMS must contain %q, got %q", want, sums)
	}
	if got := read(t, filepath.Join(h, "2026-12-10.log")); !strings.HasSuffix(got, " day ten\n") {
		t.Fatalf("today's file: %q", got)
	}
}

func TestRestartCompressesLeftovers(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 12)
	w, err := Open(dir, Options{Now: func() time.Time { return now }, Location: loc})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(msg("10.0.0.1", "before restart", day(9, 12)))
	w.Close()

	now = day(11, 8) // stopped for over a day before restarting
	w2 := open(t, dir, &now)
	w2.Wait()
	gz := filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log.gz")
	if got := gunzip(t, gz); !strings.HasSuffix(got, " before restart\n") {
		t.Fatalf("leftover file must compress at startup: %q", got)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "hosts", "SHA256SUMS")), "10.0.0.1/2026-12-09.log.gz") {
		t.Fatal("catch-up compressed files must record checksums too")
	}
}

func TestDeviceContentCannotEscapeTheArchive(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	for _, src := range []string{"../../etc", "/etc/passwd", "..", "", "a/b", `C:\x`, "fe80::1%eth0", "2001:db8::1"} {
		w.Write(msg(src, "x", day(9, 10)))
	}
	w.Flush()
	err := filepath.WalkDir(filepath.Dir(dir), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(p, filepath.Join(dir, "hosts")+string(filepath.Separator)) {
			t.Errorf("wrote outside the archive directory: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "hosts"))
	for _, e := range ents {
		if strings.ContainsAny(e.Name(), `/\:%`) || e.Name() == ".." || e.Name() == "." {
			t.Errorf("unsafe directory name: %q", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "hosts", "2001_db8__1", "2026-12-09.log")); err != nil {
		t.Errorf("IPv6 source uses _ instead of colon (Windows forbids colons): %v", err)
	}
}

func TestManyDevicesKeepEveryLine(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ { // 2400 entries across 600 devices, exceeding the simultaneously-open-files cap
				w.Write(msg(fmt.Sprintf("10.1.%d.%d", (g*300+i)%600/200, (g*300+i)%200), fmt.Sprintf("g%d-%d", g, i), day(9, 10)))
			}
		}(g)
	}
	wg.Wait()
	w.Flush()
	n := 0
	filepath.WalkDir(filepath.Join(dir, "hosts"), func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".log") {
			f, _ := os.Open(p)
			s := bufio.NewScanner(f)
			for s.Scan() {
				n++
			}
			f.Close()
		}
		return nil
	})
	if n != 2400 {
		t.Fatalf("want 2400 lines, got %d", n)
	}
}

// Disk guard: driven by fake free space.
type fakeDisk struct{ freePct float64 }

func (f *fakeDisk) free(string) (uint64, uint64, error) {
	return uint64(f.freePct * 1000), 100000, nil
}

func TestDiskGuard(t *testing.T) {
	dir := t.TempDir()
	now := day(12, 10)
	disk := &fakeDisk{freePct: 30}
	w, err := Open(dir, Options{Now: func() time.Time { return now }, Location: loc, FreeSpace: disk.free})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// three days of archive: the 9th and 10th compressed, the 12th is today
	for _, d := range []string{"2026-12-09", "2026-12-10"} {
		for _, h := range []string{"10.0.0.1", "10.0.0.2"} {
			os.MkdirAll(filepath.Join(dir, "hosts", h), 0o700)
			os.WriteFile(filepath.Join(dir, "hosts", h, d+".log.gz"), []byte("x"), 0o600)
		}
	}
	w.Write(msg("10.0.0.1", "today", day(12, 10)))
	w.Flush()

	if ev := w.Guard(); len(ev) != 0 {
		t.Fatalf("30%% must take no action: %+v", ev)
	}
	disk.freePct = 15
	ev := w.Guard()
	if len(ev) != 1 || ev[0].Kind != LowSpace || ev[0].FreePct != 15 {
		t.Fatalf("below 20%% must alert once: %+v", ev)
	}
	if ev := w.Guard(); len(ev) != 0 {
		t.Fatalf("same shortage alerts only once: %+v", ev)
	}
	disk.freePct = 22
	if ev := w.Guard(); len(ev) != 0 {
		t.Fatalf("22%% not yet at the 25%% recovery line: %+v", ev)
	}
	disk.freePct = 26
	if ev := w.Guard(); len(ev) != 1 || ev[0].Kind != SpaceRecovered {
		t.Fatalf("back above 25%% reports recovery: %+v", ev)
	}

	// 4%: delete the oldest day (12-09 for two devices); if the disk is still short after one day, keep deleting 12-10, but never today
	disk.freePct = 4
	ev = w.Guard()
	var deleted []string
	for _, e := range ev {
		if e.Kind == DeletedDay {
			deleted = append(deleted, e.Day)
		}
	}
	if strings.Join(deleted, ",") != "2026-12-09,2026-12-10" {
		t.Fatalf("want 12-09 then 12-10 deleted in order: %+v", ev)
	}
	for _, d := range []string{"2026-12-09", "2026-12-10"} {
		if m, _ := filepath.Glob(filepath.Join(dir, "hosts", "*", d+".log.gz")); len(m) != 0 {
			t.Fatalf("%s must already be deleted: %v", d, m)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-12.log")); err != nil {
		t.Fatalf("today's file must not be deleted: %v", err)
	}
	if !w.Guard()[0].Starved() {
		// only today left and still below 5%: tell the caller (which then cleans the oldest day in the database)
		t.Fatal("with no archive left to delete it must report still short")
	}
	if st := w.Stats(); st.Days != 1 || st.Oldest != "2026-12-12" {
		t.Fatalf("archive statistics: %+v", st)
	}
}

// Unwritable (here a same-name regular file blocks the device directory): only counted with the reason recorded, other devices afterwards unaffected.
func TestWriteFailureIsCountedNotFatal(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	if w.Dir() != filepath.Join(dir, "hosts") {
		t.Fatalf("Dir: %s", w.Dir())
	}
	os.WriteFile(filepath.Join(dir, "hosts", "10.0.0.9"), []byte("not a dir"), 0o600)
	w.Write(msg("10.0.0.9", "lost", day(9, 10)))
	w.Write(msg("10.0.0.1", "kept", day(9, 10)))
	w.Flush()
	st := w.Stats()
	if st.Errors != 1 || st.LastErr == "" || st.Lines != 1 {
		t.Fatalf("failure must count and keep the reason: %+v", st)
	}
	// miscellaneous files in the directory do not count toward archive days
	os.WriteFile(filepath.Join(dir, "hosts", "10.0.0.1", "notes.txt"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "hosts", "10.0.0.1", "2026-13-99.log"), []byte("x"), 0o600)
	if st := w.Stats(); st.Days != 1 || st.Hosts != 1 || st.Bytes == 0 {
		t.Fatalf("archive statistics: %+v", st)
	}
}

// Real disk query: the disk holding the temp directory has a total, and free does not exceed total.
func TestRealDiskFree(t *testing.T) {
	free, total, err := diskFree(t.TempDir())
	if err != nil || total == 0 || free > total {
		t.Fatalf("free=%d total=%d err=%v", free, total, err)
	}
	if _, _, err := diskFree(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("nonexistent directory must error")
	}
	w, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if st := w.Stats(); st.FreePct <= 0 || st.FreePct > 100 {
		t.Fatalf("free percentage: %+v", st)
	}
}

// When the data directory is given as a relative path (default ./data), the page must show an absolute path.
func TestDirIsAbsolute(t *testing.T) {
	t.Chdir(t.TempDir())
	w, err := Open("data", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if !filepath.IsAbs(w.Dir()) || filepath.Base(w.Dir()) != "hosts" {
		t.Fatalf("Dir must be an absolute path: %s", w.Dir())
	}
}

func TestDiskReadingsAndThresholds(t *testing.T) {
	free, total := uint64(20), uint64(100)
	var probeErr error
	w := &Writer{dir: t.TempDir(), opt: Options{
		Now: time.Now, Location: time.UTC,
		FreeSpace: func(path string) (uint64, uint64, error) {
			if path == "other" {
				return 70, 100, nil
			}
			return free, total, probeErr
		},
	}}
	if events := w.Guard(); len(events) != 0 || w.Stats().Low {
		t.Fatal("20 percent must not start a warning")
	}
	free = 0
	if st := w.Stats(); !st.Known || !st.Low || st.Free != 0 {
		t.Fatalf("full disk: %+v", st)
	}
	if events := w.Guard(); len(events) != 2 || events[0].Kind != LowSpace || !events[1].Starved() {
		t.Fatalf("full disk events: %+v", events)
	}
	if !w.CriticalSpace(w.dir) || w.CriticalSpace("other") {
		t.Fatal("cleanup must check the selected volume")
	}
	free = 5
	if events := w.Guard(); len(events) != 0 || w.CriticalSpace(w.dir) {
		t.Fatal("5 percent must not trigger cleanup")
	}
	for _, failure := range []struct {
		free, total uint64
		err         error
	}{{0, 0, nil}, {0, 100, os.ErrPermission}, {101, 100, nil}} {
		free, total, probeErr = failure.free, failure.total, failure.err
		if w.Stats().Known || len(w.Guard()) != 0 || w.CriticalSpace(w.dir) {
			t.Fatal("invalid storage readings must not trigger cleanup or recovery")
		}
	}
	free, total, probeErr = 22, 100, nil
	if len(w.Guard()) != 0 || !w.Stats().Low {
		t.Fatal("warning must remain active until recovery")
	}
	free = 25
	if events := w.Guard(); len(events) != 1 || events[0].Kind != SpaceRecovered || w.Stats().Low {
		t.Fatalf("recovery events: %+v", events)
	}
}

func TestUnreadableArchiveDoesNotTriggerDatabaseCleanup(t *testing.T) {
	w := &Writer{dir: filepath.Join(t.TempDir(), "missing"), opt: Options{
		Now: time.Now, Location: time.UTC,
		FreeSpace: func(string) (uint64, uint64, error) { return 1, 100, nil },
	}}
	if events := w.Guard(); len(events) != 1 || events[0].Kind != LowSpace {
		t.Fatalf("unexpected cleanup after scan failure: %+v", events)
	}
}

func TestDiskPathsAreIndependent(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	program := filepath.Join(root, "bin")
	work := filepath.Join(root, "service")
	w := &Writer{dir: filepath.Join(data, "hosts"), programDir: program, workDir: work}
	w.opt.FreeSpace = func(dir string) (uint64, uint64, error) {
		return map[string]uint64{program: 85, work: 2, data: 50, w.dir: 10}[dir], 100, nil
	}
	st := w.Stats()
	if !st.Program.Known || st.Program.Low || st.Program.Free != 85 || st.Working.Free != 2 || st.Data.Free != 50 || !st.Low {
		t.Fatalf("mixed filesystem readings: %+v", st)
	}
	w.programDir = ""
	if w.Stats().Program.Known {
		t.Fatal("missing executable path must not fall back to another volume")
	}
}

func TestOpenDetectsRuntimeDirectories(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	w, err := Open(data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	st := w.Stats()
	if st.Program.Dir != filepath.Dir(real) || st.Working.Dir != cwd || st.Data.Dir != data || st.Dir != filepath.Join(data, "hosts") {
		t.Fatalf("unexpected runtime directories: %+v", st)
	}
}
