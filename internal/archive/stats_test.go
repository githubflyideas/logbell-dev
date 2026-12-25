package archive

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Counting the files of a large archive takes a second, and the page and the health check asked for it again and again.
func TestCountingFilesIsRationed(t *testing.T) {
	w, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	put := func(host, day string) {
		dir := filepath.Join(w.dir, host)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, day+".log"), []byte("12345\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("10.0.0.1", "2026-12-01")
	if st := w.Stats(); st.Hosts != 1 || st.Days != 1 || st.Bytes != 6 || st.Oldest != "2026-12-01" {
		t.Fatalf("%+v", st)
	}
	put("10.0.0.2", "2026-11-30") // a small archive is counted every time
	if st := w.Stats(); st.Hosts != 2 || st.Days != 2 || st.Oldest != "2026-11-30" {
		t.Fatalf("%+v", st)
	}
	w.walkNext = time.Now().Add(time.Hour) // as after a long count
	put("10.0.0.3", "2026-11-29")
	if st := w.Stats(); st.Hosts != 2 || !st.Known || st.Dir == "" {
		t.Fatalf("%+v", st)
	}
	if d := w.Disk(); d.Hosts != 0 || !d.Known || d.Total == 0 || !d.Data.Known {
		t.Fatalf("%+v", d)
	}
	w.walkNext = time.Now().Add(-time.Second)
	if st := w.Stats(); st.Hosts != 3 {
		t.Fatalf("%+v", st)
	}
}
