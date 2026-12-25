package archive

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Parsing workers run in parallel, so around midnight a line received before it can be
// written after one received past it. That used to hand today's open file to the
// compressor, which deleted it while it was still being written: every later line of the
// day went to an unlinked file and was gone.
func TestLinesOutOfOrderAroundMidnightAreKept(t *testing.T) {
	for round := 0; round < 40; round++ {
		dir := t.TempDir()
		now := day(9, 23)
		w := open(t, dir, &now)
		midnight := time.Date(2026, 12, 10, 0, 0, 0, 0, loc)
		var want []string
		put := func(text string, at time.Time) {
			w.Write(msg("10.0.0.1", text, at))
			want = append(want, text)
		}
		put("before", midnight.Add(-time.Minute))
		now = midnight.Add(time.Millisecond)
		for i := 0; i < 4; i++ {
			put(fmt.Sprintf("after %d", i), midnight.Add(time.Duration(2*i+1)*time.Millisecond))
			put(fmt.Sprintf("late %d", i), midnight.Add(-time.Duration(i+1)*time.Millisecond))
		}
		for h := 1; h < 6; h++ {
			now = midnight.Add(time.Duration(h) * time.Hour)
			put(fmt.Sprintf("hour %d", h), now)
			w.Flush()
			w.Wait()
		}
		w.Close()
		sort.Strings(want)
		if got := readAll(t, dir); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("round %d: archived %d of %d lines:\n got  %q\n want %q", round, len(got), len(want), got, want)
		}
		if st := w.Stats(); st.Errors != 0 {
			t.Fatalf("errors: %+v", st)
		}
	}
}

// Lines keep arriving for yesterday and today while yesterday is being compressed over and over.
func TestLateLinesDuringCompressionAreKept(t *testing.T) {
	dir := t.TempDir()
	now := day(10, 9)
	w := open(t, dir, &now)
	var want []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				text := fmt.Sprintf("g%d i%d", g, i)
				w.Write(msg(fmt.Sprintf("10.0.0.%d", i%3), text, day(9+(g+i)%2, 9)))
				mu.Lock()
				want = append(want, text)
				mu.Unlock()
				if i%20 == 0 {
					w.Flush()
				}
			}
		}(g)
	}
	wg.Wait()
	w.Flush()
	w.Wait()
	w.Close()
	sort.Strings(want)
	if got := readAll(t, dir); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("archived %d of %d lines", len(got), len(want))
	}
	checkSums(t, dir)
}

// checkSums does what sha256sum -c does: one line per archive, each matching its file, none missing.
func checkSums(t *testing.T, dir string) {
	t.Helper()
	hosts := filepath.Join(dir, "hosts")
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(read(t, filepath.Join(hosts, sumsFile))), "\n") {
		if l == "" {
			continue
		}
		s, rel, ok := strings.Cut(l, "  ")
		if !ok || seen[rel] {
			t.Fatalf("bad or repeated checksum line %q", l)
		}
		seen[rel] = true
		if got := sum(t, filepath.Join(hosts, filepath.FromSlash(rel))); got != s {
			t.Fatalf("%s: recorded %s, file has %s", rel, s, got)
		}
	}
	files, _ := filepath.Glob(filepath.Join(hosts, "*", "*.gz"))
	if len(files) != len(seen) {
		t.Fatalf("%d archives, %d checksums", len(files), len(seen))
	}
}

// Yesterday stays open for a moment after midnight, so that stragglers do not cost a second compression.
func TestYesterdayIsCompressedAfterAGracePeriod(t *testing.T) {
	dir := t.TempDir()
	midnight := time.Date(2026, 12, 10, 0, 0, 0, 0, loc)
	now := midnight.Add(-time.Second)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "x", now))
	log := filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log")
	now = midnight.Add(time.Minute)
	w.Flush()
	w.Wait()
	if _, err := os.Stat(log); err != nil {
		t.Fatalf("one minute after midnight the file must still be open: %v", err)
	}
	now = midnight.Add(3 * time.Minute)
	w.Flush()
	w.Wait()
	if got := gunzip(t, log+".gz"); !strings.HasSuffix(got, " x\n") {
		t.Fatalf("three minutes after midnight it must be compressed: %q", got)
	}
}

// A device that went silent hours before midnight has no open file left; its day is compressed all the same.
func TestSilentDeviceIsCompressedToo(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "x", now))
	w.Flush()
	now = now.Add(idleClose + time.Second)
	w.Flush()
	if len(w.files) != 0 || w.handles != 0 {
		t.Fatalf("an idle device must release its file: %d entries, %d handles", len(w.files), w.handles)
	}
	now = day(10, 0)
	w.Flush()
	w.Wait()
	if _, err := os.Stat(filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log.gz")); err != nil {
		t.Fatalf("the silent device's day must be compressed: %v", err)
	}
}

// A failed compression is tried again within the hour, without a restart.
func TestFailedCompressionIsRetried(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 23)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "x", now))
	gz := filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log.gz")
	if err := os.MkdirAll(gz, 0o700); err != nil { // in the way
		t.Fatal(err)
	}
	now = day(10, 1)
	w.Flush()
	w.Wait()
	if w.Errors() == 0 {
		t.Fatal("the failure must be counted")
	}
	if left, _ := filepath.Glob(gz + ".tmp"); len(left) != 0 {
		t.Fatalf("a failed attempt must clean up: %v", left)
	}
	if err := os.Remove(gz); err != nil {
		t.Fatal(err)
	}
	now = now.Add(sweepEvery)
	w.Flush()
	w.Wait()
	if got := gunzip(t, gz); !strings.HasSuffix(got, " x\n") {
		t.Fatalf("retry: %q", got)
	}
	checkSums(t, dir)
}

// Stopping must not wait for hundreds of files: what has not started yet is left for the next start.
func TestCloseLeavesQueuedCompressionForTheNextStart(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	for i := 0; i < packers; i++ {
		w.slots <- struct{}{} // every slot is taken
	}
	for i := 0; i < 20; i++ {
		w.Write(msg(fmt.Sprintf("10.0.0.%d", i), "x", now))
	}
	now = day(10, 1)
	w.Flush()
	done := make(chan struct{})
	go func() { w.Close(); close(done) }()
	for closing := false; !closing; time.Sleep(time.Millisecond) {
		w.mu.Lock()
		closing = w.closing
		w.mu.Unlock()
	}
	for i := 0; i < packers; i++ {
		<-w.slots
	}
	<-done
	if gz, _ := filepath.Glob(filepath.Join(dir, "hosts", "*", "*.gz")); len(gz) != 0 {
		t.Fatalf("queued files must be left alone after Close: %d compressed", len(gz))
	}
	w = open(t, dir, &now)
	w.Wait()
	if gz, _ := filepath.Glob(filepath.Join(dir, "hosts", "*", "*.gz")); len(gz) != 20 {
		t.Fatalf("the next start must finish the job: %d of 20", len(gz))
	}
	checkSums(t, dir)
}

// While the disk refuses writes the lines wait in memory; when it accepts them again nothing is missing.
func TestLinesSurviveADiskThatFailsForAWhile(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	host := filepath.Join(dir, "hosts", "10.0.0.1")
	if err := os.WriteFile(host, nil, 0o600); err != nil { // in the way of the device directory
		t.Fatal(err)
	}
	var want []string
	for i := 0; i < 500; i++ {
		text := fmt.Sprintf("line %03d %s", i, strings.Repeat("x", 100))
		w.Write(msg("10.0.0.1", text, now))
		want = append(want, text)
		if i%100 == 0 {
			if err := w.Flush(); err == nil {
				t.Fatal("the failure must be returned")
			}
		}
	}
	if st := w.Stats(); st.Errors == 0 || st.Lines != 0 {
		t.Fatalf("nothing is written yet, and that must show: %+v", st)
	}
	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, dir); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("archived %d of %d lines", len(got), len(want))
	}
	if w.pending != 0 || w.Stats().Lines != 500 {
		t.Fatalf("pending %d, lines %d", w.pending, w.Stats().Lines)
	}
}

// The memory held for a failing disk has a limit; past it lines are lost, and counted.
func TestPendingLinesAreBounded(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.pending = maxPending - 100
	w.Write(msg("10.0.0.1", strings.Repeat("x", 200), now))
	if st := w.Stats(); st.Errors != 1 || !strings.Contains(st.LastErr, "new lines are lost") {
		t.Fatalf("a dropped line must be counted and explained: %+v", st)
	}
	w.pending = 0
}

// Up to 3.7.2 a crash while compressing could leave half a gzip member behind. The lines are all
// still in the .log file; the archive must come out readable, with every line once.
func TestHalfWrittenArchiveIsRepaired(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "hosts", "10.0.0.1")
	if err := os.MkdirAll(host, 0o700); err != nil {
		t.Fatal(err)
	}
	pack := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write([]byte(s))
		z.Close()
		return b.Bytes()
	}
	line := func(i int) string { return fmt.Sprintf("2026-12-09T10:00:00.000Z 10.0.0.1 line %d\n", i) }
	log := line(1) + line(2) + line(3)
	for name, half := range map[string][]byte{"header": pack(log)[:5], "body": pack(log)[:20], "trailer": pack(log)[:len(pack(log))-3]} {
		gz := filepath.Join(host, "2026-12-09.log.gz")
		if err := os.WriteFile(gz, append(pack(line(0)), half...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(host, "2026-12-09.log"), []byte(log), 0o600); err != nil {
			t.Fatal(err)
		}
		now := day(10, 9)
		w := open(t, dir, &now)
		w.Wait()
		w.Close()
		if got := gunzip(t, gz); got != line(0)+log {
			t.Fatalf("cut in the %s: %q", name, got)
		}
		checkSums(t, dir)
	}
}

// An archive damaged in some other way is not touched up: every byte stays, and so do the new lines.
func TestDamagedArchiveIsKeptWhole(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "hosts", "10.0.0.1")
	if err := os.MkdirAll(host, 0o700); err != nil {
		t.Fatal(err)
	}
	gz := filepath.Join(host, "2026-12-09.log.gz")
	junk := []byte("not a gzip file at all")
	if err := os.WriteFile(gz, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "2026-12-09.log"), []byte("new line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := day(10, 9)
	w := open(t, dir, &now)
	w.Wait()
	b := []byte(read(t, gz))
	if !bytes.HasPrefix(b, junk) {
		t.Fatalf("existing bytes must stay: %q", b)
	}
	z, err := gzip.NewReader(bytes.NewReader(b[len(junk):]))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(z); err != nil || string(got) != "new line\n" {
		t.Fatalf("%q %v", got, err)
	}
}

// When the .log cannot be deleted after archiving (Windows, while someone reads it), the next attempt must not archive it twice.
func TestUndeletableSourceIsNotArchivedTwice(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "first", now))
	log := filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log")
	w.Flush()
	before := read(t, log)
	now = day(10, 1)
	w.Flush()
	w.Wait()
	put := func(s string) { // the state after a deletion that failed
		if err := os.WriteFile(log, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		w.mu.Lock()
		w.packed[log] = int64(len(before))
		w.mu.Unlock()
	}
	put(before)
	if err := w.compress(log); err != nil {
		t.Fatal(err)
	}
	if got := gunzip(t, log+".gz"); got != before {
		t.Fatalf("archived twice: %q", got)
	}
	put(before + "late\n")
	if err := w.compress(log); err != nil {
		t.Fatal(err)
	}
	if got := gunzip(t, log+".gz"); got != before+"late\n" {
		t.Fatalf("only the new part must be added: %q", got)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("the source must be gone: %v", err)
	}
	checkSums(t, dir)
}

// Days the disk guard deletes leave no checksum behind, or sha256sum -c would report them as missing.
func TestDeletedDaysLeaveNoChecksum(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	disk := &fakeDisk{freePct: 50}
	w, err := Open(dir, Options{Now: func() time.Time { return now }, Location: loc, FreeSpace: disk.free})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for d := 9; d < 12; d++ {
		now = day(d, 10)
		w.Write(msg("10.0.0.1", "x", now))
		w.Write(msg("10.0.0.2", "y", now))
		now = day(d+1, 1)
		w.Flush()
		w.Wait()
	}
	checkSums(t, dir)
	disk.freePct = 1
	if ev := w.Guard(); len(ev) != 5 { // low, three days deleted, nothing left
		t.Fatalf("events: %+v", ev)
	}
	checkSums(t, dir)
}
