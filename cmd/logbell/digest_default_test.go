package main

import (
	"testing"

	"github.com/githubflyideas/logbell/internal/settings"
)

func TestDigestDefault(t *testing.T) {
	for _, c := range []struct {
		wait, interval string
		want           settings.DigestConfig
	}{
		{"", "", settings.DefaultDigest()},
		{"0", "5m", settings.DigestConfig{Enabled: false, WaitSec: 0, IntervalSec: 300}},
		{"1500ms", "", settings.DigestConfig{Enabled: true, WaitSec: 2, IntervalSec: 60}},
		{"nonsense", "-1s", settings.DefaultDigest()},
	} {
		t.Setenv("LOGBELL_DIGEST_WAIT", c.wait)
		t.Setenv("LOGBELL_DIGEST_INTERVAL", c.interval)
		if got := digestDefault(); got != c.want {
			t.Errorf("%q %q: %+v, want %+v", c.wait, c.interval, got, c.want)
		}
	}
}
