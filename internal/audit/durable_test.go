package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reopen(t *testing.T, path string) *Log {
	t.Helper()
	l, err := Open(filepath.Dir(path))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// openBroken opens a log that should fail its check. It is usable all the same, so it holds the
// file, and Windows does not let go of a directory with an open file in it.
func openBroken(t *testing.T, path string) error {
	t.Helper()
	l, err := Open(filepath.Dir(path))
	if l != nil {
		l.Close()
	}
	return err
}

// A power failure can cut the last record short. The next one used to be written onto the
// fragment, and the log failed verification from then on, through every restart.
func TestARecordCutShortDoesNotBreakTheChain(t *testing.T) {
	for _, cut := range []int{1, 2, 40, 150} {
		l, path := fill(t, 5)
		l.Close()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b[:len(b)-cut], 0o600); err != nil {
			t.Fatal(err)
		}
		l = reopen(t, path)
		l.Add("admin", "10.0.0.1", "after the power failure", "", "ok", "")
		r := l.Verify()
		if !r.OK || r.Count != 6 { // 4 whole ones, the note about the fragment, and the new one
			t.Fatalf("cut by %d bytes: %+v", cut, r)
		}
		if got := l.Recent(2); got[1].Action != "incomplete last audit record set aside" || got[1].Seq != 5 {
			t.Fatalf("the repair itself must be on record: %+v", got)
		}
		torn, err := os.ReadFile(path + ".torn")
		if err != nil || !strings.HasPrefix(string(torn), `{"seq":5,`) {
			t.Fatalf("the fragment must be kept: %q %v", torn, err)
		}
		l.Close()
		if r := reopen(t, path).Verify(); !r.OK || r.Count != 6 {
			t.Fatalf("after a restart: %+v", r)
		}
	}
}

// Logs that an earlier version already damaged this way verify again: every record in them is intact.
func TestAFragmentWrittenOverByAnOlderVersionIsIgnored(t *testing.T) {
	l, path := fill(t, 4)
	l.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	lines[2] = lines[2][:60] + lines[2] // the fragment of a third record, then the third record
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(strings.Join(lines, ""))
	l = reopen(t, path)
	if r := l.Verify(); !r.OK || r.Count != 4 || !strings.Contains(r.Message, "1 incomplete") {
		t.Fatalf("%+v", r)
	}
	l.Add("admin", "ip", "next", "", "ok", "")
	if r := l.Verify(); !r.OK || r.Count != 5 {
		t.Fatalf("%+v", r)
	}
	l.Close()
	// Tampering is still found in such a line, and a line without any record in it is still refused.
	write(strings.Replace(strings.Join(lines, ""), `"action":"action 3"`, `"action":"nothing"`, 1))
	if err := openBroken(t, path); err == nil {
		t.Fatal("an altered record behind a fragment must be found")
	}
	lines[2] = "garbage\n"
	write(strings.Join(lines, ""))
	if err := openBroken(t, path); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("garbage must be found: %v", err)
	}
}

// While the disk refuses writes, records wait in order; afterwards the chain has no gap.
func TestRecordsWaitForTheDisk(t *testing.T) {
	l, path := fill(t, 2)
	good := l.f
	l.f = readOnly(t, path)
	for i := 3; i <= 6; i++ {
		l.Add("admin", "ip", fmt.Sprintf("action %d", i), "", "ok", "")
	}
	if ok, d := l.WriteHealth(); ok || !strings.Contains(d, "4 records waiting") {
		t.Fatalf("%v %q", ok, d)
	}
	if got := l.Recent(1); got[0].Action != "action 6" {
		t.Fatalf("the page must show them meanwhile: %+v", got)
	}
	if r := l.Verify(); !r.OK || r.Count != 2 {
		t.Fatalf("what is on disk is still whole: %+v", r)
	}
	l.f = good
	l.Retry()
	if ok, d := l.WriteHealth(); !ok {
		t.Fatalf("recovered, so healthy again: %q", d)
	}
	if r := l.Verify(); !r.OK || r.Count != 6 {
		t.Fatalf("%+v", r)
	}
}

func readOnly(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path) // writing to it fails
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// The queue has an end; what does not fit is counted, and that count is put on record.
func TestLostRecordsAreCountedInTheLog(t *testing.T) {
	l, path := fill(t, 1)
	good := l.f
	l.f = readOnly(t, path)
	for i := 0; i < maxPending; i++ { // fill the queue without a failed write for each
		l.pending = append(l.pending, nil)
	}
	l.Add("admin", "ip", "too many", "", "ok", "")
	l.Add("admin", "ip", "too many", "", "ok", "")
	if ok, d := l.WriteHealth(); ok || !strings.Contains(d, "2 lost") {
		t.Fatalf("%v %q", ok, d)
	}
	l.pending, l.f = nil, good
	l.Retry()
	last := l.Recent(1)[0]
	if last.Detail != `{"records":2}` || last.Result != "fail" {
		t.Fatalf("%+v", last)
	}
	if r := l.Verify(); !r.OK || r.Count != 2 {
		t.Fatalf("%+v", r)
	}
	if ok, _ := l.WriteHealth(); !ok {
		t.Fatal("healthy again")
	}
}

// A record written only in part is taken back before it is tried again.
func TestAHalfWrittenRecordIsTakenBack(t *testing.T) {
	l, path := fill(t, 3)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":4,"half`); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Truncate(path, l.size); err != nil { // what flush does after a short write
		t.Fatal(err)
	}
	l.Add("admin", "ip", "again", "", "ok", "")
	if r := l.Verify(); !r.OK || r.Count != 4 {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile(path)
	if err != nil || int64(len(b)) != l.size {
		t.Fatalf("size on disk %d, expected %d (%v)", len(b), l.size, err)
	}
	var e Entry
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err := json.Unmarshal([]byte(lines[3]), &e); err != nil || e.Action != "again" {
		t.Fatalf("%q %v", lines[3], err)
	}
}
