package syslog

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// reKVOracle is the regexp findKV replaced, kept only as the test oracle.
var reKVOracle = regexp.MustCompile(`([A-Za-z_][\w.-]{0,63})=("(?:[^"\\]|\\.)*"|[^\s,;)]*)`)

var kvCases = []string{
	"", "=", "a=", "=b", "a=b", "a=b c=d", `user="bob smith" ip=10.0.0.1`, `x="unterminated y=1`,
	`k="esc \" quote" n=2`, `k="ends with backslash\`, "k=\"bad \\\n newline\" z=9", "9abc=1", "_a=1", "a.b-c_d=v;e=f,g=h)i=j",
	"Task=VT0, Ip=10.0.1.2, User=admin, Command=\"display interface brief\"",
	strings.Repeat("k", 70) + "=v", strings.Repeat("k", 64) + "=v", strings.Repeat("k", 63) + "=v", "-" + strings.Repeat("k", 63) + "=v",
	"a==b", "a=b=c d", "a=\"\"", "a=\"x\"y", "\u65e5\u5fd7 \u7528\u6237=\u5f20\u4e09 a=1", "a=\xff\xfe b=2", "srcip=1.1.1.1\tdstip=2.2.2.2",
	"pad=1 " + strings.Repeat("p", 4096), "msg=\"a=b c=d\" e=f", ".x=1", "x.=1", "a=b)c=d", "(a=b)",
}

func TestFindKVMatchesTheRegex(t *testing.T) {
	for _, s := range kvCases {
		if got, want := findKV(s), reKVOracle.FindAllStringSubmatch(s, -1); !reflect.DeepEqual(got, want) {
			t.Errorf("%q:\n got  %q\n want %q", s, got, want)
		}
	}
}

func FuzzFindKV(f *testing.F) {
	for _, s := range kvCases {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := findKV(s), reKVOracle.FindAllStringSubmatch(s, -1); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q:\n got  %q\n want %q", s, got, want)
		}
	})
}

// Long content must not slow parsing: with the regexp a 4 KB line took over 4 ms, a hundred times a short log.
// Judged as a ratio to a short log, so it holds under the race detector and on slow machines.
func TestLongLineParsesFast(t *testing.T) {
	short := "<187>Dec  4 10:00:01 sw1 %LINK-3-UPDOWN: Interface Gi1/0/2, changed state to down pad=1"
	long := short + " " + strings.Repeat("p", 4096)
	// Each figure is the fastest of several equal time slices. Equal slices
	// keep preemption on a busy host from landing on the long line alone,
	// and noise only ever adds time, so the minimum is the honest figure.
	per := func(l string) time.Duration {
		Parse(l, "10.0.0.1", time.Now())
		best := time.Duration(1 << 62)
		for range 5 {
			n, st := 0, time.Now()
			for time.Since(st) < 4*time.Millisecond {
				Parse(l, "10.0.0.1", time.Now())
				n++
			}
			best = min(best, time.Since(st)/time.Duration(n))
		}
		return best
	}
	s, l := per(short), per(long)
	if l > 50*s { // idle hosts measure ~16x, loaded ones up to ~33x; the regexp it replaced was ~100x
		t.Fatalf("a 4 KB line takes %v, %.0f× a short one (%v)", l, float64(l)/float64(s), s)
	}
}

func TestHeadKeepsWholeRunes(t *testing.T) {
	if head("abc", 5) != "abc" || head("abcdef", 3) != "abc" {
		t.Fatal("ascii")
	}
	s := "ab\u7aef\u53e3" // the CJK character is 3 bytes starting at byte 2
	for n := 2; n <= 4; n++ {
		if got := head(s, n); got != "ab" {
			t.Fatalf("head(%q, %d) = %q, must not split a character", s, n, got)
		}
	}
	if head(s, 5) != "ab\u7aef" {
		t.Fatal(head(s, 5))
	}
}

// Events only look at the start of the body: a long log with its keywords up front is still recognized.
func TestLongMessageStillClassified(t *testing.T) {
	m := Parse("<187>Dec  4 10:00:01 sw1 %LINK-3-UPDOWN: Interface Gi1/0/2, changed state to down "+strings.Repeat("x ", 4000), "10.0.0.1", time.Now())
	if !m.HasEvent("port_down") {
		t.Fatalf("events %v", m.Events)
	}
}
