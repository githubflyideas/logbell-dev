package web

import (
	"testing"

	"github.com/githubflyideas/logbell/internal/archive"
)

func TestDiskHealth(t *testing.T) {
	for _, test := range []struct {
		stats archive.Volume
		ok    bool
	}{
		{archive.Volume{}, false},
		{archive.Volume{Known: true, Low: true}, false},
		{archive.Volume{Known: true, FreePct: 22, Low: true}, false},
		{archive.Volume{Known: true, FreePct: 25}, true},
	} {
		got := diskCheck("disk", test.stats)
		if got.OK != test.ok || got.Detail == "" {
			t.Fatalf("disk check for %+v: %+v", test.stats, got)
		}
	}
}
