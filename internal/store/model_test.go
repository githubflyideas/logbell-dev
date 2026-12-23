package store

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// naive is the specification: the straightforward way to filter a slice.
func naive(all []syslog.Message, q LogQuery) []string {
	var out []syslog.Message
	for _, m := range all {
		if !q.From.IsZero() && m.Received.UnixMilli() < q.From.UnixMilli() {
			continue
		}
		if !q.To.IsZero() && m.Received.UnixMilli() >= q.To.UnixMilli() {
			continue
		}
		if q.Host != "" && m.Host != q.Host && m.Source != q.Host {
			continue
		}
		if q.MaxSev >= 0 && q.MaxSev < 7 && m.Severity > q.MaxSev {
			continue
		}
		if q.Text != "" && !strings.Contains(strings.ToLower(m.Raw), strings.ToLower(q.Text)) {
			continue
		}
		out = append(out, m)
	}
	// the time filter and ordering use the receive time (the device clock may be wrong); equal timestamps resolve by insertion order, newest insert first
	sort.SliceStable(out, func(i, j int) bool { return out[i].Received.After(out[j].Received) })
	var ids []string
	for _, m := range out {
		ids = append(ids, m.Raw)
	}
	return ids
}

// The SQL path must agree with the naive filter for any mix of filters.
func TestQueryLogsAgreesWithNaiveModel(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rng := rand.New(rand.NewSource(42))
	base := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	hosts := []string{"core1", "core2", "edge-a", "edge-b"}
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}
	var all []syslog.Message
	for i := 0; i < 600; i++ {
		h := hosts[rng.Intn(len(hosts))]
		raw := fmt.Sprintf("%s %s unique%04d %s", words[rng.Intn(len(words))], h, i, words[rng.Intn(len(words))])
		m := syslog.Message{Time: base.Add(time.Duration(i) * 4 * time.Minute), Received: base.Add(time.Duration(i) * 4 * time.Minute), Host: h,
			Source: "10.0.0." + fmt.Sprint(1+rng.Intn(3)), Severity: rng.Intn(8), Raw: raw, Message: raw}
		all = append(all, m)
		st.Add(m)
	}
	st.Flush()
	for trial := 0; trial < 120; trial++ {
		q := LogQuery{MaxSev: -1, Limit: 5000}
		if rng.Intn(2) == 0 {
			q.Host = append(hosts, "10.0.0.2")[rng.Intn(5)]
		}
		if rng.Intn(2) == 0 {
			q.MaxSev = rng.Intn(8)
		}
		if rng.Intn(3) == 0 {
			q.Text = words[rng.Intn(len(words))]
		}
		if rng.Intn(2) == 0 {
			q.From = base.Add(time.Duration(rng.Intn(1200)) * 4 * time.Minute)
		}
		if rng.Intn(2) == 0 {
			q.To = base.Add(time.Duration(rng.Intn(2400)) * 4 * time.Minute)
		}
		rows, err := st.QueryLogs(context.Background(), q)
		if err != nil {
			t.Fatalf("%+v: %v", q, err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.Raw)
		}
		want := naive(all, q)
		if len(got) != len(want) {
			t.Fatalf("trial %d %+v: SQL returned %d rows, model %d", trial, q, len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("trial %d %+v: row %d differs:\n sql   %s\n model %s", trial, q, i, got[i], want[i])
			}
		}
	}
}

// Paging by BeforeID must visit every row exactly once, in a stable order, for any page size.
func TestPagingCoversEveryRowExactlyOnce(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const n = 137
	now := time.Now()
	for i := 0; i < n; i++ {
		raw := fmt.Sprintf("row %03d", i)
		st.Add(syslog.Message{Time: now.Add(time.Duration(i) * time.Second), Received: now, Host: "h", Severity: 6, Raw: raw, Message: raw})
	}
	st.Flush()
	for _, page := range []int{1, 2, 7, 50, 136, 137, 500} {
		seen := map[int64]bool{}
		var before int64
		var last int64 = 1 << 62
		for loops := 0; loops < n+2; loops++ {
			rows, err := st.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: page, BeforeID: before})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				break
			}
			for _, r := range rows {
				if seen[r.ID] {
					t.Fatalf("page=%d: id %d twice", page, r.ID)
				}
				if r.ID >= last {
					t.Fatalf("page=%d: ids not strictly descending (%d after %d)", page, r.ID, last)
				}
				seen[r.ID], last = true, r.ID
			}
			before = rows[len(rows)-1].ID
		}
		if len(seen) != n {
			t.Fatalf("page=%d: visited %d of %d", page, len(seen), n)
		}
	}
}

// A search term containing FTS or SQL metacharacters is data, never syntax.
func TestHostileSearchTermsAreHarmless(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	for _, raw := range []string{`say "hello" world`, "50% done", "a_b c", "it's fine", "x OR y", "NEAR(a b)", "col:val", "back\\slash"} {
		st.Add(syslog.Message{Time: now, Received: now, Host: "h", Severity: 6, Raw: raw, Message: raw})
	}
	st.Flush()
	for _, term := range []string{`"`, `'`, `"hello"`, "%", "_", "x OR y", "NEAR(a b)", "col:val", `\`, "*", "(", ")", "--", ";DROP TABLE logs;--", "a' OR '1'='1"} {
		rows, err := st.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Text: term, Limit: 50})
		if err != nil {
			t.Errorf("%q → error %v", term, err)
			continue
		}
		for _, r := range rows {
			if !strings.Contains(strings.ToLower(r.Raw), strings.ToLower(term)) {
				t.Errorf("%q returned unrelated row %q", term, r.Raw)
			}
		}
	}
	// the table is still there and intact
	rows, err := st.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 50})
	if err != nil || len(rows) != 8 {
		t.Fatalf("data damaged: %d rows, %v", len(rows), err)
	}
}
