package web

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// The stats API must expose the drop-rule discard count; file-watch must expose the overlong-line count.
func TestStatsFilteredAndFileWatchOversized(t *testing.T) {
	e := newEnv(t)
	e.s.FileTailer = syslog.NewFileTailer(nil, filepath.Join(e.dir, "file_offsets.json"))
	adm := e.client()
	if code, _ := adm.login("admin", adminPass); code != 200 {
		t.Fatalf("login: %d", code)
	}
	ingest := func() map[string]any {
		t.Helper()
		code, m := adm.do("GET", "/api/v1/stats", "")
		if code != 200 {
			t.Fatalf("stats: %d %v", code, m)
		}
		ig, _ := m["ingest"].(map[string]any)
		if ig == nil {
			t.Fatalf("stats missing ingest: %v", m)
		}
		return ig
	}
	before, ok := ingest()["filtered"].(float64)
	if !ok {
		t.Fatal("stats ingest missing filtered counter")
	}
	syslog.Stats.Filtered.Add(2)
	if got := ingest()["filtered"].(float64); got != before+2 {
		t.Fatalf("filtered=%v, want %v", got, before+2)
	}
	code, m := adm.do("GET", "/api/v1/file-watch", "")
	if code != 200 {
		t.Fatalf("file-watch: %d %v", code, m)
	}
	if _, ok := m["oversized"].(float64); !ok {
		t.Fatalf("file-watch missing oversized counter: %v", m)
	}
}

// The overview drop count and the file-watch overlong count are rendered by the script.
func TestFrontendFilteredAndOversized(t *testing.T) {
	js := asset(t, "app.js")
	for _, want := range []string{"ig.filtered", "{1} dropped by rules", "r.oversized", "{1} overlong lines skipped"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}
