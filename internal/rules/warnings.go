package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Warnings checks rule logic for correctness and returns advisories (it does not block saving).
// Only provable problems are reported: self-contradictory conditions that can never fire, always-true conditions that fire on every log line,
// redundant conditions, duplication/shadowing by another rule, ratio thresholds that clearly false-fire, and likely misspelled field names.
// Anything uncertain is not reported -- a false warning hurts the experience more than no warning.
// Call Validate first (to fill defaults); without it, judgement uses literal values and the results still hold.
func Warnings(rs []Rule) []string {
	w := &warner{seen: map[string]bool{}, pairSeen: map[string]bool{}}
	for i := range rs {
		w.checkRule(&rs[i])
	}
	w.checkPairs(rs)
	return w.out
}

type warner struct {
	out      []string
	seen     map[string]bool
	pairSeen map[string]bool
}

func (w *warner) add(r *Rule, format string, args ...any) {
	msg := fmt.Sprintf("Rule \"%s\": %s", r.Name, fmt.Sprintf(format, args...))
	if !w.seen[msg] {
		w.seen[msg] = true
		w.out = append(w.out, msg)
	}
}

func (w *warner) never(r *Rule, format string, args ...any) {
	w.add(r, format+", so this rule can never fire", args...)
}

// plainLiteral reports whether a regex is just plain text (no metacharacters), in which case substring reasoning applies.
func plainLiteral(p string) bool {
	return p != "" && !strings.ContainsAny(p, `\.+*?()|[]{}^$`)
}

// tautologyRegex reports whether a regex matches any string (it can match the empty string, unanchored).
// Only provable forms are recognised; no general regex-language reasoning.
func tautologyRegex(p string) bool {
	s := p
	for _, pre := range []string{"(?i)", "(?s)", "(?is)", "(?si)"} {
		s = strings.TrimPrefix(s, pre)
	}
	switch s {
	case ".*", ".*?", "(.*)", "[\\s\\S]*", "[\\s\\S]*?", "(.|\\n)*":
		return true
	}
	// Top-level empty branch: foo| or |foo matches the empty string and, unanchored, hits any input.
	if !strings.ContainsAny(s, "^$()[]{}") && (strings.HasPrefix(s, "|") || strings.HasSuffix(s, "|")) {
		return true
	}
	return false
}

var alwaysPresent = map[string]bool{"source": true, "level": true, "severity": true, "message": true, "raw": true}

var levelNames = map[string]bool{
	"emerg": true, "alert": true, "crit": true, "error": true,
	"warning": true, "notice": true, "info": true, "debug": true,
}

// condVals parses the comma-separated values of in/nin (same semantics as compile, lowercased).
func condVals(c *Cond) []string {
	var out []string
	for _, v := range strings.FieldsFunc(c.Value, func(r rune) bool { return r == ',' || r == '\uff0c' }) {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	return out
}

func condNum(c *Cond) (float64, bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(c.Value), 64)
	return n, err == nil
}

// severityEqOK reports whether an eq/in value for the severity field could be a real level (canonical "0".."7").
func severityEqOK(v string) bool {
	n, err := strconv.Atoi(v)
	return err == nil && strconv.Itoa(n) == v && n >= 0 && n <= 7
}

// condImpossible reports whether a single condition can never hold by itself.
func condImpossible(c *Cond) bool {
	switch c.Op {
	case "ncontains":
		return c.Value == ""
	case "in":
		vals := condVals(c)
		if len(vals) == 0 {
			return true
		}
		if c.Field == "severity" {
			for _, v := range vals {
				if severityEqOK(v) {
					return false
				}
			}
			return true
		}
		if c.Field == "level" {
			for _, v := range vals {
				if levelNames[v] {
					return false
				}
			}
			return true
		}
	case "nregex":
		return tautologyRegex(c.Value)
	case "nexists":
		return alwaysPresent[c.Field]
	case "eq":
		if c.Field == "severity" {
			return !severityEqOK(strings.ToLower(c.Value))
		}
		if c.Field == "level" {
			return !levelNames[strings.ToLower(c.Value)]
		}
	case "gt", "ge", "lt", "le":
		if c.Field == "severity" {
			if n, ok := condNum(c); ok {
				switch c.Op {
				case "gt":
					return n >= 7
				case "ge":
					return n > 7
				case "lt":
					return n <= 0
				case "le":
					return n < 0
				}
			}
		}
	}
	return false
}

// condTautology reports whether a single condition always holds (restricts no log line).
func condTautology(c *Cond) bool {
	switch c.Op {
	case "contains", "prefix":
		return c.Value == ""
	case "nin":
		return len(condVals(c)) == 0
	case "exists":
		return alwaysPresent[c.Field]
	case "regex":
		return tautologyRegex(c.Value)
	case "gt", "ge", "lt", "le":
		if c.Field == "severity" {
			if n, ok := condNum(c); ok {
				switch c.Op {
				case "gt":
					return n < 0
				case "ge":
					return n <= 0
				case "lt":
					return n > 7
				case "le":
					return n >= 7
				}
			}
		}
	case "in":
		if c.Field == "level" {
			vals := condVals(c)
			for name := range levelNames {
				found := false
				for _, v := range vals {
					found = found || v == name
				}
				if !found {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (w *warner) checkRule(r *Rule) {
	// Match / Exclude
	if r.Match != "" && r.Match == r.Exclude {
		w.never(r, "match and exclude are the same regex %q, so every match is excluded", r.Match)
	} else if plainLiteral(r.Match) && plainLiteral(r.Exclude) && strings.Contains(r.Match, r.Exclude) {
		w.never(r, "the exclude text %q is contained in the match text %q, so every match is excluded", r.Exclude, r.Match)
	}
	if r.Exclude != "" && tautologyRegex(r.Exclude) {
		w.never(r, "the exclude regex %q matches any log, so everything is excluded", r.Exclude)
	}
	matchTaut := r.Match != "" && tautologyRegex(r.Match)

	// Duplicates within the list
	for _, lst := range []struct {
		name string
		vals []string
	}{{"event", r.Events}, {"device", r.Hosts}, {"group-by field", r.GroupFields}} {
		seen := map[string]bool{}
		for _, v := range lst.vals {
			if seen[v] {
				w.add(r, "%s list contains %q twice; one is redundant", lst.name, v)
			}
			seen[v] = true
		}
	}

	// Likely misspelled field name
	for i := range r.Conds {
		w.checkFieldName(r, r.Conds[i].Field)
	}
	for _, f := range r.GroupFields {
		w.checkFieldName(r, f)
	}

	// The condition itself
	anyLogic := r.Logic == "any"
	impossible := 0
	for i := range r.Conds {
		c := &r.Conds[i]
		if condImpossible(c) {
			impossible++
			if !anyLogic {
				w.never(r, "the condition \"%[2]s %[3]s\" on field %[1]s can never be true", c.Field, Ops[c.Op], c.Value)
			}
		}
	}
	if anyLogic && len(r.Conds) > 0 && impossible == len(r.Conds) {
		w.never(r, "none of the field conditions can ever be true, so \"any\" cannot be satisfied")
	}
	// Duplicate condition (redundant under either logic)
	seenCond := map[string]bool{}
	for i := range r.Conds {
		c := &r.Conds[i]
		v := c.Value
		if c.Op != "regex" && c.Op != "nregex" {
			v = strings.ToLower(v)
		}
		k := c.Field + "\x00" + c.Op + "\x00" + v
		if seenCond[k] {
			w.add(r, "the condition \"%[2]s %[3]s\" on field %[1]s appears twice; one is redundant", c.Field, Ops[c.Op], c.Value)
		}
		seenCond[k] = true
	}
	if !anyLogic {
		w.checkCondPairs(r)
		w.checkNumericRanges(r)
		for i := range r.Conds {
			if condTautology(&r.Conds[i]) {
				w.add(r, "the condition \"%[2]s %[3]s\" on field %[1]s is always true and therefore redundant",
					r.Conds[i].Field, Ops[r.Conds[i].Op], r.Conds[i].Value)
			}
		}
	}
	if matchTaut && r.restrictive() {
		w.add(r, "the match regex %q matches any log; the condition is redundant", r.Match)
	}
	if r.MaxSeverity != nil && *r.MaxSeverity >= 7 && r.restrictive() {
		w.add(r, "the severity condition \"debug or higher\" includes every severity and is redundant")
	}

	// Always fires: no restricting conditions at all
	if r.Enabled && !r.restrictive() {
		scope := "every log"
		if len(r.Hosts) > 0 {
			scope = "every log of the selected devices"
		}
		if r.Mode == "drop" {
			w.add(r, "there is no restricting condition, so %s would be discarded", scope)
		} else {
			w.add(r, "there is no restricting condition, so it fires on %s (at least %[3]d times within %[2]s, silent for %[4]s)",
				scope, r.Window, max(r.Count, 1), r.Cooldown)
		}
	}

	if r.Mode == "drop" && (r.Count > 1 || r.Absent > 0 || r.RatioPct > 0) {
		w.add(r, "drop mode acts on single lines, so the count threshold, ratio and absence timeout have no effect")
	}

	// Ratio threshold: with a denominator floor of 0, one log line is 100%.
	if r.Enabled && r.Mode != "drop" && r.RatioPct > 0 && r.RatioMin <= 0 {
		w.add(r, "the ratio alert has no minimum sample count (ratio_min); with a single log in the window the share is 100%%, which invites false alarms. Set a lower bound such as 20")
	}
}

// restrictive reports whether a rule has conditions that truly restrict the log range (excluding device scope, judged separately).
func (r *Rule) restrictive() bool {
	if len(r.Events) > 0 || r.Module != "" || r.Mnemonic != "" || r.Exclude != "" {
		return true
	}
	if r.MaxSeverity != nil && *r.MaxSeverity < 7 {
		return true
	}
	if r.Match != "" && !tautologyRegex(r.Match) {
		return true
	}
	if len(r.Conds) == 0 {
		return false
	}
	if r.Logic == "any" {
		for i := range r.Conds {
			if condTautology(&r.Conds[i]) {
				return false
			}
		}
		return true
	}
	for i := range r.Conds {
		if !condTautology(&r.Conds[i]) {
			return true
		}
	}
	return false
}

func (w *warner) checkCondPairs(r *Rule) {
	for i := 0; i < len(r.Conds); i++ {
		for j := i + 1; j < len(r.Conds); j++ {
			a, b := &r.Conds[i], &r.Conds[j]
			if a.Field != b.Field {
				continue
			}
			key := fmt.Sprintf("%s\x00%d\x00%d", r.Name, i, j)
			w.condPair(r, a, b, key)
			w.condPair(r, b, a, key)
		}
	}
}

// pairVerdict is what comparePair finds about an ordered pair of conditions on one field.
type pairVerdict int

const (
	pairFine      pairVerdict = iota // the pair is consistent and both conditions matter
	pairNever                        // no value can satisfy both conditions
	pairRedundant                    // a implies b, so b adds nothing
)

// condPair checks the ordered pair (a, b) for contradiction/redundancy with a as the main condition.
func (w *warner) condPair(r *Rule, a, b *Cond, pairKey string) {
	switch comparePair(a, b) {
	case pairNever:
		if w.pairSeen[pairKey+"never"] {
			return
		}
		w.pairSeen[pairKey+"never"] = true
		w.never(r, "field %s requires both \"%s %s\" and \"%s %s\", which contradict each other",
			a.Field, Ops[a.Op], a.Value, Ops[b.Op], b.Value)
	case pairRedundant:
		if w.pairSeen[pairKey+"redundant"] {
			return
		}
		w.pairSeen[pairKey+"redundant"] = true
		w.add(r, "the condition \"%[2]s %[3]s\" on field %[1]s is already covered by \"%[4]s %[5]s\" and is redundant",
			a.Field, Ops[b.Op], b.Value, Ops[a.Op], a.Value)
	}
}

// comparePair decides whether a and b, on the same field, contradict each
// other or whether a makes b redundant. Values compare case-insensitively.
func comparePair(a, b *Cond) pairVerdict {
	av, bv := strings.ToLower(a.Value), strings.ToLower(b.Value)
	switch a.Op {
	case "eq":
		return compareEq(a, b, av, bv)
	case "contains":
		switch b.Op {
		case "ncontains":
			return neverIf(bv != "" && strings.Contains(av, bv))
		case "contains":
			return redundantIf(av != bv && strings.Contains(av, bv))
		}
	case "ncontains":
		return redundantIf(b.Op == "ncontains" && av != bv && strings.Contains(bv, av))
	case "prefix":
		return comparePrefix(b.Op, av, bv)
	case "exists":
		return neverIf(b.Op == "nexists")
	case "nexists":
		return compareNexists(b, bv)
	case "in":
		return compareIn(condVals(a), b, bv)
	case "nin":
		if b.Op == "nin" {
			avals, bvals := condVals(a), condVals(b)
			// A larger nin set is stricter; a smaller set is subsumed.
			return redundantIf(subset(bvals, avals) && len(avals) > len(bvals))
		}
	case "regex":
		return neverIf(b.Op == "nregex" && a.Value == b.Value)
	}
	return pairFine
}

// compareEq handles a = "eq": a fixes the value, so b either accepts it
// (redundant) or rejects it (never).
func compareEq(a, b *Cond, av, bv string) pairVerdict {
	switch b.Op {
	case "eq":
		return neverIf(av != bv)
	case "ne":
		return neverOrRedundant(av == bv)
	case "contains":
		return neverOrRedundant(!strings.Contains(av, bv))
	case "ncontains":
		return neverIf(bv != "" && strings.Contains(av, bv))
	case "prefix":
		return neverOrRedundant(!strings.HasPrefix(av, bv))
	case "in":
		return neverOrRedundant(!containsStr(condVals(b), av))
	case "nin":
		return neverIf(containsStr(condVals(b), av))
	case "exists":
		return neverOrRedundant(av == "")
	case "nexists":
		return neverIf(av != "")
	case "gt", "ge", "lt", "le":
		_, ok := parseFieldNum(a.Value)
		return neverIf(!ok)
	}
	return pairFine
}

// comparePrefix handles a = "prefix".
func comparePrefix(bop, av, bv string) pairVerdict {
	switch bop {
	case "prefix":
		switch {
		case av == bv:
			return pairFine // duplicate condition, already reported
		case strings.HasPrefix(av, bv):
			return pairRedundant
		case !strings.HasPrefix(bv, av):
			return pairNever
		}
	case "ncontains":
		return neverIf(bv != "" && strings.Contains(av, bv))
	case "contains":
		return redundantIf(strings.Contains(av, bv))
	}
	return pairFine
}

// compareNexists handles a = "nexists": only conditions that an empty
// value can satisfy are compatible with it.
func compareNexists(b *Cond, bv string) pairVerdict {
	switch b.Op {
	case "contains", "prefix":
		return neverIf(bv != "")
	case "in", "gt", "ge", "lt", "le":
		return pairNever
	case "regex":
		re, err := regexp.Compile(b.Value)
		return neverIf(err == nil && !re.MatchString(""))
	}
	return pairFine
}

// compareIn handles a = "in" with its value list avals.
func compareIn(avals []string, b *Cond, bv string) pairVerdict {
	switch b.Op {
	case "in":
		bvals := condVals(b)
		if len(intersect(avals, bvals)) == 0 && len(avals) > 0 && len(bvals) > 0 {
			return pairNever
		}
		// A larger in set is looser; it is subsumed by a smaller set.
		return redundantIf(subset(avals, bvals) && len(bvals) > len(avals))
	case "nin":
		return neverIf(len(avals) > 0 && subset(avals, condVals(b)))
	case "ne":
		return neverIf(len(avals) == 1 && avals[0] == bv)
	case "contains":
		return neverIf(len(avals) > 0 && !anyContains(avals, bv))
	case "ncontains":
		return neverIf(bv != "" && len(avals) > 0 && allContain(avals, bv))
	case "prefix":
		return neverIf(len(avals) > 0 && !anyPrefix(avals, bv))
	case "exists":
		return redundantIf(len(avals) > 0)
	case "nexists":
		return neverIf(len(avals) > 0)
	case "gt", "ge", "lt", "le":
		if len(avals) == 0 {
			return pairFine
		}
		for _, v := range avals {
			if _, ok := parseFieldNum(v); ok {
				return pairFine
			}
		}
		return pairNever
	}
	return pairFine
}

func neverIf(c bool) pairVerdict {
	if c {
		return pairNever
	}
	return pairFine
}

func redundantIf(c bool) pairVerdict {
	if c {
		return pairRedundant
	}
	return pairFine
}

// neverOrRedundant is for a b that a fixed value either fails or always passes.
func neverOrRedundant(fails bool) pairVerdict {
	if fails {
		return pairNever
	}
	return pairRedundant
}

// checkNumericRanges checks whether same-field numeric bounds form an empty set, whether an eq value falls outside the bounds, and whether a bound is subsumed by a stricter one.
func (w *warner) checkNumericRanges(r *Rule) {
	type bounds struct {
		lo, hi         float64
		loSet, hiSet   bool
		loStrict       bool
		hiStrict       bool
		loCond, hiCond *Cond
	}
	byField := map[string]*bounds{}
	var fields []string
	get := func(f string) *bounds {
		if byField[f] == nil {
			byField[f] = &bounds{}
			fields = append(fields, f)
		}
		return byField[f]
	}
	for i := range r.Conds {
		c := &r.Conds[i]
		n, ok := condNum(c)
		if !ok {
			continue
		}
		b := get(c.Field)
		switch c.Op {
		case "gt", "ge":
			strict := c.Op == "gt"
			if b.loSet && (n < b.lo || (n == b.lo && !strict && b.loStrict)) {
				w.add(r, "the condition \"%[2]s %[3]s\" on field %[1]s is covered by a stricter lower bound and is redundant", c.Field, Ops[c.Op], c.Value)
			}
			if !b.loSet || n > b.lo || (n == b.lo && strict) {
				b.lo, b.loSet, b.loStrict, b.loCond = n, true, strict, c
			}
		case "lt", "le":
			strict := c.Op == "lt"
			if b.hiSet && (n > b.hi || (n == b.hi && !strict && b.hiStrict)) {
				w.add(r, "the condition \"%[2]s %[3]s\" on field %[1]s is covered by a stricter upper bound and is redundant", c.Field, Ops[c.Op], c.Value)
			}
			if !b.hiSet || n < b.hi || (n == b.hi && strict) {
				b.hi, b.hiSet, b.hiStrict, b.hiCond = n, true, strict, c
			}
		}
	}
	sort.Strings(fields)
	for _, f := range fields {
		b := byField[f]
		if b.loSet && b.hiSet && (b.lo > b.hi || (b.lo == b.hi && (b.loStrict || b.hiStrict))) {
			w.never(r, "field %s requires both \"%s %s\" and \"%s %s\", an empty numeric range",
				f, Ops[b.loCond.Op], b.loCond.Value, Ops[b.hiCond.Op], b.hiCond.Value)
		}
		// The eq number falls outside the bounds
		for i := range r.Conds {
			c := &r.Conds[i]
			if c.Field != f || c.Op != "eq" {
				continue
			}
			n, ok := parseFieldNum(c.Value)
			if !ok {
				continue // Contradictions between non-numeric eq and numeric conditions are already reported in condPair.
			}
			if (b.loSet && (n < b.lo || (n == b.lo && b.loStrict))) ||
				(b.hiSet && (n > b.hi || (n == b.hi && b.hiStrict))) {
				w.never(r, "field %s must equal %s and also lie outside that range: the conditions contradict each other", f, c.Value)
			}
		}
	}
}

func parseFieldNum(v string) (float64, bool) {
	n, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), "%"), 64)
	return n, err == nil
}

func containsStr(vals []string, v string) bool {
	for _, x := range vals {
		if x == v {
			return true
		}
	}
	return false
}

func subset(a, b []string) bool {
	for _, v := range a {
		if !containsStr(b, v) {
			return false
		}
	}
	return true
}

func intersect(a, b []string) []string {
	var out []string
	for _, v := range a {
		if containsStr(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func anyContains(vals []string, sub string) bool {
	for _, v := range vals {
		if strings.Contains(v, sub) {
			return true
		}
	}
	return false
}

func allContain(vals []string, sub string) bool {
	for _, v := range vals {
		if !strings.Contains(v, sub) {
			return false
		}
	}
	return len(vals) > 0
}

func anyPrefix(vals []string, pre string) bool {
	for _, v := range vals {
		if strings.HasPrefix(v, pre) {
			return true
		}
	}
	return false
}

// knownFields is the built-in fields plus fields the parser actually extracts (see internal/syslog and the UI field table).
// Dynamic fields from key=value / JSON in logs are not listed, so only near-miss names that look misspelled are flagged.
var knownFields = []string{
	"host", "source", "vendor", "module", "mnemonic", "level", "severity", "message", "raw", "input",
	"interface", "port_desc", "state", "src_ip", "user", "status", "method", "path",
	"client_ip", "duration_ms", "upstream", "upstream_status", "backend", "server", "neighbor",
}

func (w *warner) checkFieldName(r *Rule, field string) {
	if field == "" || containsStr(knownFields, field) {
		return
	}
	for _, k := range knownFields {
		if strings.EqualFold(field, k) {
			w.add(r, "field name %q differs in case from the built-in field %q; names are case-sensitive, did you mean %q? (ignore if the log itself uses this name)",
				field, k, k)
			return
		}
	}
	best, bestD := "", 3
	for _, k := range knownFields {
		if d := editDistance(strings.ToLower(field), k); d < bestD {
			best, bestD = k, d
		}
	}
	if bestD <= 1 || (bestD == 2 && len(field) >= 6) {
		w.add(r, "field name %q is not a known field; did you mean %q? (ignore if the log itself uses this name)", field, best)
	}
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

// checkPairs handles duplication/shadowing: with identical conditions and grouping, when one rule's threshold is no stricter than another's,
// the stricter rule's alerts necessarily duplicate the looser one's. Ratio rules have different semantics and do not participate.
func (w *warner) checkPairs(rs []Rule) {
	for i := 0; i < len(rs); i++ {
		for j := i + 1; j < len(rs); j++ {
			a, b := &rs[i], &rs[j]
			if !a.Enabled || !b.Enabled || a.RatioPct > 0 || b.RatioPct > 0 {
				continue
			}
			if (a.Mode == "drop") != (b.Mode == "drop") {
				if condSignature(a) == condSignature(b) {
					if a.Mode == "drop" {
						w.add(b, "it has the same conditions as drop rule \"%s\": logs are discarded before storage and this rule never fires", a.Name)
					} else {
						w.add(a, "it has the same conditions as drop rule \"%s\": logs are discarded before storage and this rule never fires", b.Name)
					}
				}
				continue
			}
			if ruleSignature(a) != ruleSignature(b) {
				continue
			}
			ac, bc := max(a.Count, 1), max(b.Count, 1)
			aw, bw := a.Window, b.Window
			if aw <= 0 {
				aw = Duration(5 * time.Minute)
			}
			if bw <= 0 {
				bw = Duration(5 * time.Minute)
			}
			aEasier := ac <= bc && aw >= bw && a.Cooldown <= b.Cooldown
			bEasier := bc <= ac && bw >= aw && b.Cooldown <= a.Cooldown
			switch {
			case aEasier && bEasier:
				w.add(b, "it has the same conditions and thresholds as rule \"%s\" and raises duplicate alerts", a.Name)
			case aEasier:
				w.add(b, "it has the same conditions as rule \"%s\" with a stricter threshold, so its alerts duplicate that rule's", a.Name)
			case bEasier:
				w.add(a, "it has the same conditions as rule \"%s\" with a stricter threshold, so its alerts duplicate that rule's", b.Name)
			}
		}
	}
}

func condSignature(r *Rule) string {
	sorted := func(vals []string) string {
		cp := append([]string(nil), vals...)
		sort.Strings(cp)
		return strings.Join(cp, ",")
	}
	var conds []string
	for i := range r.Conds {
		c := &r.Conds[i]
		v := c.Value
		if c.Op != "regex" && c.Op != "nregex" {
			v = strings.ToLower(v)
		}
		conds = append(conds, c.Field+"\x00"+c.Op+"\x00"+v)
	}
	sort.Strings(conds)
	sev := ""
	if r.MaxSeverity != nil {
		sev = strconv.Itoa(*r.MaxSeverity)
	}
	logic := r.Logic
	if len(r.Conds) <= 1 {
		logic = ""
	}
	return strings.Join([]string{
		r.Match, r.Exclude, strings.ToLower(r.Module), strings.ToLower(r.Mnemonic), sev,
		sorted(r.Hosts), sorted(r.Events), strings.Join(conds, ";"), logic,
	}, "\x00")
}

func ruleSignature(r *Rule) string {
	sorted := func(vals []string) string {
		cp := append([]string(nil), vals...)
		sort.Strings(cp)
		return strings.Join(cp, ",")
	}
	var conds []string
	for i := range r.Conds {
		c := &r.Conds[i]
		v := c.Value
		if c.Op != "regex" && c.Op != "nregex" {
			v = strings.ToLower(v)
		}
		conds = append(conds, c.Field+"\x00"+c.Op+"\x00"+v)
	}
	sort.Strings(conds)
	sev := ""
	if r.MaxSeverity != nil {
		sev = strconv.Itoa(*r.MaxSeverity)
	}
	logic := r.Logic
	if len(r.Conds) <= 1 {
		logic = ""
	}
	groupBy := r.GroupBy
	if groupBy == "" {
		groupBy = "host"
	}
	return strings.Join([]string{
		r.Mode, r.Match, r.Exclude, strings.ToLower(r.Module), strings.ToLower(r.Mnemonic), sev,
		sorted(r.Hosts), sorted(r.Events), strings.Join(conds, ";"), logic,
		groupBy, sorted(r.GroupFields),
	}, "\x00")
}
