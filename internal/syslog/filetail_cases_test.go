package syslog

import "testing"

// Per-case regression for file-watch path matching: ** recursion, single-level globs, source recovery and watchability.
type doublestarCase struct {
	pattern string
	path    string
	want    bool
}

var doublestarCases = []doublestarCase{
	{
		pattern: "/var/log/**/*.log",
		path:    "/var/log/a.log",
		want:    true,
	},
	{
		pattern: "/var/log/**/*.log",
		path:    "/var/log/sw1/2026/a.log",
		want:    true,
	},
	{
		pattern: "/var/log/**/*.log",
		path:    "/var/log/a.txt",
		want:    false,
	},
	{
		pattern: "/var/log/*.log",
		path:    "/var/log/a.log",
		want:    true,
	},
	{
		pattern: "/var/log/*.log",
		path:    "/var/log/sw1/a.log",
		want:    false,
	},
	{
		pattern: "/data/hosts/**/2026-*.log",
		path:    "/data/hosts/10.0.0.1/2026-12-10.log",
		want:    true,
	},
	{
		pattern: "/data/hosts/**/2026-*.log",
		path:    "/data/hosts/10.0.0.1/2025-12-10.log",
		want:    false,
	},
	{
		pattern: "/a/**/b/**/c.log",
		path:    "/a/x/b/y/z/c.log",
		want:    true,
	},
	{
		pattern: "/a/**/b/**/c.log",
		path:    "/a/b/c.log",
		want:    true,
	},
	{
		pattern: "/a/**/b/**/c.log",
		path:    "/a/x/c.log",
		want:    false,
	},
	{
		pattern: "**/*.log",
		path:    "a/b/c.log",
		want:    true,
	},
	{
		pattern: "**/*.log",
		path:    "c.log",
		want:    true,
	},
	{
		pattern: "/var/log/sw?.log",
		path:    "/var/log/sw1.log",
		want:    true,
	},
	{
		pattern: "/var/log/sw?.log",
		path:    "/var/log/sw12.log",
		want:    false,
	},
	{
		pattern: "/var/log/[a-c].log",
		path:    "/var/log/b.log",
		want:    true,
	},
	{
		pattern: "/var/log/[a-c].log",
		path:    "/var/log/z.log",
		want:    false,
	},
}

func TestMatchDoublestarCases(t *testing.T) {
	for _, c := range doublestarCases {
		t.Run(c.pattern+"|"+c.path, func(t *testing.T) {
			if got := matchDoublestar(c.pattern, c.path); got != c.want {
				t.Errorf("matchDoublestar(%q,%q)=%v, want %v", c.pattern, c.path, got, c.want)
			}
		})
	}
}

type sourceCase struct {
	path string
	want string
}

var sourceCases = []sourceCase{
	{
		path: "/data/hosts/10.0.0.1/2026-12-10.log",
		want: "10.0.0.1",
	},
	{
		path: "/var/log/remote/core-sw1/messages",
		want: "core-sw1",
	},
	{
		path: "/var/log/syslog",
		want: "syslog",
	},
	{
		path: "/var/log/nginx/access.log",
		want: "nginx",
	},
	{
		path: "app.log",
		want: "app",
	},
	{
		path: "/data/192.168.1.254.log",
		want: "192.168.1.254",
	},
	{
		path: "/var/log/rsyslog/fw1.log",
		want: "fw1",
	},
}

func TestSourceFromPathCases(t *testing.T) {
	for _, c := range sourceCases {
		t.Run(c.path, func(t *testing.T) {
			if got := sourceFromPath(c.path); got != c.want {
				t.Errorf("sourceFromPath(%q)=%q, want %q", c.path, got, c.want)
			}
		})
	}
}

type watchableCase struct {
	path string
	want bool
}

var watchableCases = []watchableCase{
	{
		path: "/var/log/a.log",
		want: true,
	},
	{
		path: "/var/log/a.txt",
		want: true,
	},
	{
		path: "/var/log/a.gz",
		want: false,
	},
	{
		path: "/var/log/.hidden",
		want: false,
	},
	{
		path: "/var/log/SHA256SUMS",
		want: false,
	},
	{
		path: "/var/log/a.zip",
		want: false,
	},
	{
		path: "/var/log/messages",
		want: true,
	},
}

func TestIsWatchableFileCases(t *testing.T) {
	for _, c := range watchableCases {
		t.Run(c.path, func(t *testing.T) {
			if got := isWatchableFile(c.path); got != c.want {
				t.Errorf("isWatchableFile(%q)=%v, want %v", c.path, got, c.want)
			}
		})
	}
}
