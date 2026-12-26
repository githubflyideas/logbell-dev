package main

import (
	"os"
	"strings"
	"testing"
)

// Go stamps a binary "modified" when the tree holds a file Git does not ignore, so what the release workflow writes before it builds has to be ignored.
func TestWhatTheReleaseWorkflowWritesIsIgnored(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	ignored, err := os.ReadFile("../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	// Windows checkouts turn line endings into CRLF; compare the lines the same way on every system.
	text := func(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }
	ignoredText := "\n" + text(ignored)
	for _, dir := range []string{"out", "notes"} {
		if !strings.Contains(text(workflow), "mkdir -p "+dir) {
			t.Errorf("the release workflow no longer creates %s/; update this test", dir)
		}
		if !strings.Contains(ignoredText, "\n/"+dir+"/\n") {
			t.Errorf(".gitignore does not list /%s/: release binaries would report themselves as modified", dir)
		}
	}
}
