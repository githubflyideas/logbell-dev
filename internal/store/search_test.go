package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A search used to pick its way of looking anew for every weekly file and every page: the exact hits of this
// week came mixed with loose hits of last week, and after the last page of exact hits loose ones followed.
func TestSearchKeepsToOneWay(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	add := func(at time.Time, texts ...string) {
		for i, text := range texts {
			s.Add(logAt("sw1", "10.0.0.1", text, 4, at.Add(time.Duration(i)*time.Second)))
		}
	}
	add(now.AddDate(0, 0, -21), "link flap: the uplink", "uplink flap old")
	add(now.AddDate(0, 0, -14), "flap seen on uplink")
	add(now.Add(-time.Hour), "uplink flap one", "flap of an uplink", "uplink flap two")
	s.Flush()
	if n := len(s.shardsFor(0, 0, 0)); n < 3 {
		t.Fatalf("%d files, want three weeks", n)
	}
	find := func(q LogQuery) (string, int64) {
		t.Helper()
		q.MaxSev = -1
		rows, err := s.QueryLogs(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		var last int64
		for _, r := range rows {
			_, text, _ := strings.Cut(r.Raw, "app: ")
			if text == "" {
				text = r.Message.Message
			}
			out = append(out, text)
			last = r.ID
		}
		return strings.Join(out, " | "), last
	}
	if got, _ := find(LogQuery{Text: "uplink flap"}); got != "uplink flap two | uplink flap one | uplink flap old" {
		t.Fatalf("%q", got)
	}
	got, last := find(LogQuery{Text: "uplink flap", Limit: 2})
	if got != "uplink flap two | uplink flap one" {
		t.Fatalf("%q", got)
	}
	got, last = find(LogQuery{Text: "uplink flap", Limit: 2, BeforeID: last})
	if got != "uplink flap old" {
		t.Fatalf("%q", got)
	}
	if got, _ = find(LogQuery{Text: "uplink flap", BeforeID: last}); got != "" {
		t.Fatalf("after the end: %q", got)
	}
	// Nothing is exact: every page is loose.
	got, last = find(LogQuery{Text: "seen uplink", Limit: 1})
	if got != "flap seen on uplink" {
		t.Fatalf("%q", got)
	}
	if got, _ = find(LogQuery{Text: "seen uplink", Limit: 1, BeforeID: last}); got != "" {
		t.Fatalf("%q", got)
	}
	if got, last = find(LogQuery{Text: "the link", Limit: 1}); got != "link flap: the uplink" || last == 0 {
		t.Fatalf("%q", got)
	}
	if got, _ = find(LogQuery{Text: "uplink OR nothing"}); got != "" {
		t.Fatalf("operators are taken as written: %q", got)
	}
}

// The list of sources is sorted by their last log and has a limit, so the silent ones were the first to fall off it, and
// their silence was never noted.
func TestSilenceAmongManySources(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	s.Add(logAt("quiet", "10.9.0.1", "last words", 6, now.Add(-9*24*time.Hour)))
	s.Add(logAt("", "10.9.0.2", "no name", 6, now.Add(-2*time.Hour)))
	for i := range maxSources {
		s.Add(logAt(fmt.Sprintf("sw%d", i), fmt.Sprintf("10.1.%d.%d", i/250, i%250), "hello", 6, now.Add(-time.Minute)))
	}
	s.Flush()
	for _, src := range []string{"10.9.0.1", "10.9.0.2", "10.1.0.1", "10.99.0.1"} {
		if err := s.SetSourceThreshold(src, 60); err != nil {
			t.Fatal(err)
		}
	}
	got := s.SilenceCheck(now)
	if len(got) != 2 || got[0].Key != "10.9.0.1" || got[0].Host != "quiet" || !strings.HasPrefix(got[0].Text, "source quiet (10.9.0.1) has sent no log for 216h0m0s (0 entries in the last 24 hours") ||
		got[1].Key != "10.9.0.2" || got[1].Message != "source 10.9.0.2 has sent no log for 2h0m0s" || !strings.Contains(got[1].Text, "(1 entries") {
		t.Fatalf("%+v", got)
	}
	if again := s.SilenceCheck(now.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("%+v", again)
	}
	s.Add(logAt("quiet", "10.9.0.1", "back", 6, now.Add(2*time.Minute)))
	s.Flush()
	if back := s.SilenceCheck(now.Add(3 * time.Minute)); len(back) != 1 || !back[0].Recovered || !strings.HasPrefix(back[0].Text, "source quiet (10.9.0.1) is sending logs again (") {
		t.Fatalf("%+v", back)
	}
	if err := s.SetSourceThreshold("10.9.0.2", 0); err != nil { // no longer watched: its mark goes without a word
		t.Fatal(err)
	}
	if a := s.SilenceCheck(now.Add(4 * time.Minute)); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
	var marks int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM source_state WHERE alerted_at > 0`).Scan(&marks); err != nil || marks != 0 {
		t.Fatalf("%d marks left, %v", marks, err)
	}
	if n := len(s.Sources(now.Add(4 * time.Minute))); n != maxSources {
		t.Fatalf("%d sources listed", n)
	}
}

func TestSourcesCountsAcrossFiles(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	s.Add(logAt("old-name", "10.0.0.1", "a", 6, now.Add(-6*24*time.Hour)))
	s.Add(logAt("sw1", "10.0.0.1", "b", 6, now.Add(-23*time.Hour)))
	s.Add(logAt("", "10.0.0.1", "c", 6, now.Add(-time.Hour)))
	s.Add(logAt("gone", "10.0.0.2", "d", 6, now.Add(-15*24*time.Hour)))
	s.Add(logAt("sw3", "10.0.0.3", "e", 6, now.Add(-3*24*time.Hour)))
	s.Flush()
	got := s.Sources(now)
	if len(got) != 2 || got[0].Source != "10.0.0.1" || got[0].Host != "sw1" || got[0].Count24h != 2 || got[1].Host != "sw3" || got[1].Count24h != 0 ||
		got[0].LastSeen.UnixMilli() != now.Add(-time.Hour).UnixMilli() {
		t.Fatalf("%+v", got)
	}
}
