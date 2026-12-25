package archive

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// readAll reads every file under hosts/ (.log as is, .log.gz decompressed, multiple gzip members included) and returns each line's text without timestamp and source.
func readAll(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(filepath.Join(dir, "hosts"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var r io.Reader = f
		switch {
		case strings.HasSuffix(p, ".log.gz"):
			z, err := gzip.NewReader(f)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			z.Multistream(true)
			r = z
		case strings.HasSuffix(p, ".log"):
		default:
			return nil
		}
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		for s.Scan() {
			parts := strings.SplitN(s.Text(), " ", 3)
			if len(parts) != 3 {
				t.Fatalf("%s: malformed line %q", p, s.Text())
			}
			out = append(out, parts[2])
		}
		return s.Err()
	})
	sort.Strings(out)
	return out
}

// Not a line lost: randomly interleave many devices, span several days, restart repeatedly, exceed the open-file limit,
// then read every .log and .log.gz back and match what was written line by line.
func TestRandomHistoryKeepsEveryLineExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	rng := rand.New(rand.NewPCG(7, 11))
	now := day(1, 9)
	w := open(t, dir, &now)
	var want []string
	for step := 0; step < 2000; step++ {
		switch r := rng.IntN(100); {
		case r < 1: // half a day passes: the date may change
			now = now.Add(12 * time.Hour)
			w.Flush()
		case r < 2: // restart: close and reopen (opening compresses .log files left from earlier days)
			w.Close()
			w = open(t, dir, &now)
		default:
			src := fmt.Sprintf("10.0.%d.%d", rng.IntN(2), rng.IntN(150)) // up to 300 devices, more than are kept open
			raw := fmt.Sprintf("<%d>line %d from %s", rng.IntN(191), step, src)
			if rng.IntN(20) == 0 {
				raw += "\nwith newline\\and backslash" // still one line after escaping
			}
			w.Write(msg(src, raw, now))
			want = append(want, escape(raw))
		}
	}
	w.Close()
	sort.Strings(want)
	got := readAll(t, dir)
	if len(got) != len(want) {
		t.Fatalf("wrote %d lines, archive has %d", len(want), len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d differs:\n got  %q\n want %q", i, got[i], want[i])
		}
	}
	if st := w.Stats(); st.Errors != 0 {
		t.Fatalf("errors: %+v", st)
	}
}

// Every archive's SHA-256 is in SHA256SUMS and matches the file (appending to an archive adds a new record; the last one wins).
func TestChecksumsMatchCompressedFiles(t *testing.T) {
	dir := t.TempDir()
	now := day(3, 10)
	w := open(t, dir, &now)
	for d := 3; d < 6; d++ {
		now = day(d, 10)
		for i := 0; i < 20; i++ {
			w.Write(msg(fmt.Sprintf("10.9.0.%d", i%3), fmt.Sprintf("d%d i%d", d, i), now))
		}
		now = day(d+1, 1)
		w.Flush()
		w.Wait()
	}
	w.Close()
	sums := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(read(t, filepath.Join(dir, "hosts", sumsFile))), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			t.Fatalf("bad sums line %q", l)
		}
		sums[f[1]] = f[0]
	}
	n := 0
	filepath.WalkDir(filepath.Join(dir, "hosts"), func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".gz") {
			rel, _ := filepath.Rel(filepath.Join(dir, "hosts"), p)
			if got, want := sums[filepath.ToSlash(rel)], sum(t, p); got != want {
				t.Errorf("%s: recorded %s, actual %s", rel, got, want)
			}
			n++
		}
		return nil
	})
	if n != 9 {
		t.Fatalf("3 devices × 3 days compressed, got %d archives", n)
	}
}

// Compression fails (say a directory sits where the archive goes): the .log stays, no line is lost, and the error is counted.
func TestFailedCompressionKeepsTheLog(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "must survive", now))
	w.Flush()
	log := filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log")
	if err := os.Mkdir(log+".gz", 0o700); err != nil { // occupy the archive's path
		t.Fatal(err)
	}
	now = day(10, 1)
	w.Flush()
	w.Wait()
	if got := read(t, log); !strings.Contains(got, "must survive") {
		t.Fatalf("the original log must stay when compression fails: %q", got)
	}
	st := w.Stats()
	if st.Errors == 0 || st.LastErr == "" {
		t.Fatalf("the failure must be counted and shown: %+v", st)
	}
}

// An archive for the day already exists (compressed once before a restart): a gzip member is appended and both old and new content remain.
func TestCompressAppendsToExistingArchive(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.2", "first part", now))
	now = day(10, 1)
	w.Flush()
	w.Wait()
	// clock moved back or a late log: another line for the 9th
	w.Write(msg("10.0.0.2", "second part", day(9, 23)))
	w.Flush()
	w.Wait()
	w.Close()
	got := readAll(t, dir)
	if strings.Join(got, "|") != "first part|second part" {
		t.Fatalf("both parts must be readable with zcat: %q", got)
	}
}

func TestFlushReportsWriteErrors(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.3", "x", now))
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	w.Write(msg("10.0.0.3", "y", now))
	// close the underlying file to simulate a disk error: Flush returns and counts the error without crashing
	w.mu.Lock()
	for _, hf := range w.files {
		hf.f.Close()
	}
	w.mu.Unlock()
	if err := w.Flush(); err == nil {
		t.Fatal("a write error must be returned")
	}
	if w.Stats().Errors == 0 {
		t.Fatal("and counted")
	}
	if err := w.Flush(); err != nil { // the file is opened again, and the line the error held back is written
		t.Fatal(err)
	}
	if got := readAll(t, dir); strings.Join(got, "|") != "x|y" {
		t.Fatalf("both lines must be there after the disk recovers: %q", got)
	}
}

func TestFileSHA256MissingFile(t *testing.T) {
	if _, err := fileSHA256(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("missing file must error")
	}
	if err := (&Writer{}).compress(filepath.Join(t.TempDir(), "nope.log")); err == nil {
		t.Fatal("compressing a missing file must error")
	}
}
