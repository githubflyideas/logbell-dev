package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/store"
)

// The v3.7.2 fixture holds open, acknowledged and closed incidents. It must pass the same comparison
// today, in a week and in a year, although the program closes open incidents that went quiet.
func TestUpgradedIncidentsAge(t *testing.T) {
	dir := filepath.Join("testdata", "upgrade", "v3.7.2")
	raw, err := os.ReadFile(filepath.Join(dir, "expect.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, age := range []time.Duration{0, 25 * time.Hour, 8 * 24 * time.Hour, 366 * 24 * time.Hour} {
		var exp upgradeExpect
		if err := json.Unmarshal(raw, &exp); err != nil {
			t.Fatal(err)
		}
		want := exp.API["/api/v1/incidents?limit=500"]
		list := want.(map[string]any)["incidents"].([]any)
		made, err := time.Parse(time.RFC3339Nano, list[0].(map[string]any)["last_seen"].(string))
		if err != nil {
			t.Fatal(err)
		}
		states := map[any]int{}
		for _, in := range list {
			states[in.(map[string]any)["state"]]++
		}
		if states["firing"] == 0 || states["acked"] == 0 || states["resolved"] == 0 {
			t.Fatalf("the fixture should hold every state of an incident, has %v", states)
		}

		data := filepath.Join(t.TempDir(), "data")
		if err := copyTree(filepath.Join(dir, "data"), data); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(data, 0)
		if err != nil {
			t.Fatal(err)
		}
		now := made.Add(age + time.Minute)
		closed := st.CloseQuiet(now)
		if (closed > 0) != (age > 0) {
			t.Errorf("after %s: %d incidents closed as quiet", age, closed)
		}
		shown, err := json.Marshal(map[string]any{"incidents": st.ListIncidents("", 500)})
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		var got any
		if err := json.Unmarshal(shown, &got); err != nil {
			t.Fatal(err)
		}
		agedIncidents(want, now)
		var errs []string
		upgradeContains(got, want, "incidents", &errs)
		for _, e := range errs {
			t.Errorf("after %s: %s", age, e)
		}
	}
}

// fixtureNeeded is the release whose data the next one must open: the newest one while changes are
// collected under "Unreleased", and the one before it while the newest one is being released.
func fixtureNeeded(changelog string) string {
	heads := regexp.MustCompile(`(?m)^## \[([^\]]+)\].*$`).FindAllStringSubmatchIndex(changelog, -1)
	var releases []string
	pending := false
	for i, h := range heads {
		name, end := changelog[h[2]:h[3]], len(changelog)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		if name != "Unreleased" {
			releases = append(releases, name)
		} else if strings.TrimSpace(changelog[h[1]:end]) != "" {
			pending = true
		}
	}
	if !pending && len(releases) > 0 {
		releases = releases[1:]
	}
	if len(releases) == 0 {
		return ""
	}
	return releases[0]
}

// The release workflow asks for this as well, but only where the tests are published with the program.
func TestThePreviousReleaseHasAFixture(t *testing.T) {
	for log, want := range map[string]string{
		"# C\n\n## [Unreleased]\n\n### Fixed\n\n- x\n\n## [3.8.0] - d\n\n- y\n\n## [3.7.2] - d\n": "3.8.0",
		"# C\n\n## [Unreleased]\n\n## [3.8.0] - d\n\n- y\n\n## [3.7.2] - d\n":                     "3.7.2",
		"# C\n\n## [3.8.0] - d\n\n- y\n\n## [3.7.2] - d\n":                                        "3.7.2",
		"# C\n\n## [3.0.0] - d\n": "",
	} {
		if got := fixtureNeeded(log); got != want {
			t.Errorf("%q: got %q, want %q", log, got, want)
		}
	}
	changelog, err := os.ReadFile(filepath.Join("..", "..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	v := fixtureNeeded(strings.ReplaceAll(string(changelog), "\r\n", "\n")) // Windows checks out with CRLF
	if _, err := os.Stat(filepath.Join("testdata", "upgrade", "v"+v, "expect.json")); err != nil {
		t.Errorf("no upgrade fixture of v%s: add it before the next release, see testdata/upgrade/README.md", v)
	}
}
