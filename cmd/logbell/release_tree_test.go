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
	for _, dir := range []string{"out", "notes"} {
		if !strings.Contains(string(workflow), "mkdir -p "+dir) {
			t.Errorf("the release workflow no longer creates %s/; update this test", dir)
		}
		if !strings.Contains("\n"+string(ignored), "\n/"+dir+"/\n") {
			t.Errorf(".gitignore does not list /%s/: release binaries would report themselves as modified", dir)
		}
	}
}
