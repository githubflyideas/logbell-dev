package main

import (
	"bytes"
	"context"
	"runtime/debug"
	"strings"
	"testing"
)

func TestBuildCommit(t *testing.T) {
	set := func(kv ...string) *debug.BuildInfo {
		bi := &debug.BuildInfo{}
		for i := 0; i < len(kv); i += 2 {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return bi
	}
	cases := []struct {
		name string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{"no build info", nil, false, ""},
		{"no vcs stamp", set("-trimpath", "true"), true, ""},
		{"clean", set("vcs.revision", "0123456789abcdef0123", "vcs.time", "2026-12-16T10:00:00Z", "vcs.modified", "false"), true, "commit 0123456789ab, 2026-12-16T10:00:00Z"},
		{"dirty", set("vcs.revision", "abc", "vcs.modified", "true"), true, "commit abc, modified"},
	}
	for _, c := range cases {
		if got := buildCommit(c.info, c.ok); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Scripts read the first line of -version; it stays "LogBell <version>" whatever follows.
func TestVersionFirstLineIsStable(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, &out, nil); err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	if first != "LogBell "+version {
		t.Fatalf("first line %q", first)
	}
}
