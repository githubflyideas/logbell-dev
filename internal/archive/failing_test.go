package archive

import (
	"errors"
	"testing"
	"time"
)

// A write failure is a fault of the present for ten minutes. The count stays, the health check recovers.
func TestWriteFailuresCountAsFaultForAWhile(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	w, err := Open(t.TempDir(), Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if st := w.Disk(); st.Failing || st.Errors != 0 {
		t.Fatalf("a new archive is said to fail: %+v", st)
	}
	w.fail(errors.New("no space left on device"))
	if st := w.Disk(); !st.Failing || st.Errors != 1 || st.LastErr != "no space left on device" {
		t.Fatalf("the failure is not reported: %+v", st)
	}
	now = now.Add(11 * time.Minute)
	if st := w.Disk(); st.Failing || st.Errors != 1 || st.LastErr == "" {
		t.Fatalf("a failure that is over must stay counted but no longer be a fault: %+v", st)
	}
}
