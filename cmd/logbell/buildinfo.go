package main

import (
	"runtime/debug"
	"strings"
)

// buildCommit describes the source a binary was built from, using the VCS
// stamp the Go toolchain embeds when it builds inside a git checkout:
// "commit 0123456789ab, 2026-12-16T10:00:00Z" plus ", modified" for a dirty
// tree. The time is the commit time, so rebuilding the same commit prints the
// same line. It returns "" when there is no stamp (go run, -buildvcs=false, or
// a build outside a checkout).
func buildCommit(info *debug.BuildInfo, ok bool) string {
	if !ok || info == nil {
		return ""
	}
	var rev, at string
	modified := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			at = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if rev == "" {
		return ""
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	parts := []string{"commit " + rev}
	if at != "" {
		parts = append(parts, at)
	}
	if modified {
		parts = append(parts, "modified")
	}
	return strings.Join(parts, ", ")
}
