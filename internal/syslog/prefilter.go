package syslog

import (
	"math"
	"regexp"
	"regexp/syntax"
	"strings"
)

// Re is a regex with keyword prefiltering.
//
// A set of literals is derived from the regex syntax tree: any match must contain at least one of them. Before matching, strings.Contains checks them;
// if none is present it is a definite non-match and the regex never runs. Go regexes backtrack at every position for multi-branch patterns on long text,
// and most logs are unrelated to most events, so the prefilter makes event recognition an order of magnitude faster. Results are identical to running the regex directly.
type Re struct {
	*regexp.Regexp
	lits []string // nil means no required literal could be derived; always run the regex
}

// badPatterns records built-in regexes that failed to compile; tests require it empty (no crash-prone MustCompile).
var badPatterns []string

// never matches nothing, standing in for a regex that failed to compile.
var never = regexp.MustCompile(`a\A`)

func newRe(p string) *Re {
	re, err := regexp.Compile(p)
	if err != nil {
		badPatterns = append(badPatterns, p+": "+err.Error())
		return &Re{Regexp: never}
	}
	r := &Re{Regexp: re}
	if t, err := syntax.Parse(p, syntax.Perl); err == nil {
		r.lits = required(t.Simplify())
	}
	return r
}

// prefilterOn exists only for tests to disable, verifying recognition results are identical with it on and off.
var prefilterOn = true

// MatchString prefilters first, then runs the regex.
func (r *Re) MatchString(s string) bool {
	if prefilterOn && r.lits != nil && !containsAny(s, r.lits) {
		return false
	}
	return r.Regexp.MatchString(s)
}

func containsAny(s string, lits []string) bool {
	for _, l := range lits {
		if strings.Contains(s, l) {
			return true
		}
	}
	return false
}

// required returns the literal set of which a match must contain one; nil when it cannot be determined.
func required(t *syntax.Regexp) []string {
	switch t.Op {
	case syntax.OpLiteral:
		if t.Flags&syntax.FoldCase != 0 {
			return nil // only case-sensitive patterns are handled (event regexes are already lowercased)
		}
		return []string{string(t.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return required(t.Sub[0])
	case syntax.OpRepeat:
		if t.Min >= 1 {
			return required(t.Sub[0])
		}
	case syntax.OpConcat:
		// pick the "hardest to occur" group among the parts: longer literals and fewer alternatives occur less.
		// Length alone would pick common word groups like down/up (many alternatives, all common), which filter nothing;
		// score = shortest literal length - log2(alternative count), so {bfd} beats {down,admindown,fail}.
		var best []string
		score, bestLen := -1e9, 0
		for _, c := range t.Sub {
			if l := required(c); l != nil {
				sc := float64(minEffLen(l)) - math.Log2(float64(len(l)))
				if sc > score || sc == score && minLen(l) > bestLen {
					best, score, bestLen = l, sc, minLen(l)
				}
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, c := range t.Sub {
			l := required(c)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

// commonWords are words found all over logs: prefiltering on them filters nothing, so they score as 1 character.
var commonWords = map[string]bool{
	"down": true, "up": true, "state": true, "change": true, "changed": true,
	"fail": true, "failed": true, "error": true, "high": true, "low": true,
	"lost": true, "active": true, "master": true, "backup": true, "switch": true,
	"interface": true, "port": true, "link": true, "system": true, "device": true,
	"user": true, "login": true, "config": true, "status": true, "event": true,
}

func minEffLen(l []string) int {
	m := 1 << 30
	for _, s := range l {
		n := len(s)
		if commonWords[s] {
			n = 1
		}
		if n < m {
			m = n
		}
	}
	return m
}

func minLen(l []string) int {
	m := 1 << 30
	for _, s := range l {
		if len(s) < m {
			m = len(s)
		}
	}
	return m
}
