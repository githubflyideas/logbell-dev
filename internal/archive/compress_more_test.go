package archive

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Same-day .gz already exists (e.g. the process exited mid-compression and restarted): new content appends as the next gzip member;
// decompressed whole, old and new lines are all there, not one line lost; the checksum matches the final file.
func TestCompressAppendsToExistingGzip(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 12)
	w := open(t, dir, &now)
	h := filepath.Join(dir, "hosts", "10.0.0.1")
	if err := os.MkdirAll(h, 0o700); err != nil {
		t.Fatal(err)
	}
	gz := filepath.Join(h, "2026-12-09.log.gz")
	f, err := os.Create(gz)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	z.Write([]byte("first line\n"))
	z.Close()
	f.Close()
	if err := os.WriteFile(filepath.Join(h, "2026-12-09.log"), []byte("second line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.compress(filepath.Join(h, "2026-12-09.log")); err != nil {
		t.Fatal(err)
	}
	if got := gunzip(t, gz); got != "first line\nsecond line\n" {
		t.Fatalf("two members must read out joined: %q", got)
	}
	if _, err := os.Stat(filepath.Join(h, "2026-12-09.log")); !os.IsNotExist(err) {
		t.Fatalf("original file must be deleted after successful compression: %v", err)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "hosts", "SHA256SUMS")), sum(t, gz)+"  10.0.0.1/2026-12-09.log.gz") {
		t.Fatal("checksum must match the appended file")
	}
}

// Compression failure (original file absent) must error, not be silently swallowed.
func TestCompressMissingSourceFails(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 12)
	w := open(t, dir, &now)
	if err := w.compress(filepath.Join(dir, "hosts", "nope", "2026-12-09.log")); err == nil {
		t.Fatal("missing original file must error")
	}
}

// Background compression failure counts in the statistics and the original file is kept (originals must not be lost to a compression failure).
func TestBackgroundCompressFailureKeepsSource(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 23)
	w := open(t, dir, &now)
	w.Write(msg("10.0.0.1", "keep me", day(9, 23)))
	w.Flush()
	h := filepath.Join(dir, "hosts", "10.0.0.1")
	// block the .gz location with a same-name directory, so compression cannot open the target file
	if err := os.Mkdir(filepath.Join(h, "2026-12-09.log.gz"), 0o700); err != nil {
		t.Fatal(err)
	}
	now = day(10, 1)
	w.Flush()
	w.Wait()
	if st := w.Stats(); st.Errors == 0 || st.LastErr == "" {
		t.Fatalf("compression failure must count in statistics: %+v", st)
	}
	if got := read(t, filepath.Join(h, "2026-12-09.log")); !strings.Contains(got, "keep me") {
		t.Fatalf("original must still exist after compression failure: %q", got)
	}
}

// Empty Flush and repeated Close are both safe.
func TestFlushAndCloseAreIdempotent(t *testing.T) {
	dir := t.TempDir()
	now := day(9, 10)
	w := open(t, dir, &now)
	if err := w.Flush(); err != nil {
		t.Fatalf("empty Flush: %v", err)
	}
	w.Write(msg("10.0.0.1", "x", day(9, 10)))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("repeated Close: %v", err)
	}
	if got := read(t, filepath.Join(dir, "hosts", "10.0.0.1", "2026-12-09.log")); !strings.HasSuffix(got, " x\n") {
		t.Fatalf("buffer must be written before Close: %q", got)
	}
}
