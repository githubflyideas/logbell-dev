package rules

import (
	"strings"
	"time"
)

// Covers reports whether r already raises an alert for everything other would, so that having both only doubles
// the messages. Like Warnings it says yes only when that is certain. Whether r is enabled does not matter here.
func Covers(r, other Rule) bool {
	for _, x := range []Rule{r, other} {
		if x.Mode != "" || x.Absent > 0 || x.RatioPct > 0 {
			return false
		}
	}
	if r.Match != "" && r.Match != other.Match || r.Exclude != "" && r.Exclude != other.Exclude ||
		r.Module != "" && !strings.EqualFold(r.Module, other.Module) || r.Mnemonic != "" && !strings.EqualFold(r.Mnemonic, other.Mnemonic) ||
		r.MaxSeverity != nil && (other.MaxSeverity == nil || *other.MaxSeverity > *r.MaxSeverity) ||
		!within(other.Hosts, r.Hosts) || !within(other.Events, r.Events) {
		return false
	}
	if len(r.Conds) > 0 && condSignature(&Rule{Conds: r.Conds, Logic: r.Logic}) != condSignature(&Rule{Conds: other.Conds, Logic: other.Logic}) {
		if len(r.Conds) > 1 && r.Logic == "any" || len(other.Conds) > 1 && other.Logic == "any" {
			return false
		}
		for _, c := range r.Conds {
			if !implied(c, other.Conds) {
				return false
			}
		}
	}
	count, window := threshold(r)
	if count <= 1 {
		return true
	}
	otherCount, otherWindow := threshold(other)
	return count <= otherCount && window >= otherWindow && r.GroupBy == other.GroupBy && strings.Join(r.GroupFields, ",") == strings.Join(other.GroupFields, ",")
}

// within reports whether a restriction to vals stays inside a restriction to allowed; an empty list restricts nothing.
func within(vals, allowed []string) bool {
	return len(allowed) == 0 || len(vals) > 0 && subset(vals, allowed)
}

// implied reports whether c holds whenever all of conds do.
func implied(c Cond, conds []Cond) bool {
	want := strings.ToLower(c.Value)
	for _, x := range conds {
		if x.Field != c.Field {
			continue
		}
		have := strings.ToLower(x.Value)
		if x.Op == c.Op && (x.Value == c.Value || have == want && x.Op != "regex" && x.Op != "nregex") {
			return true
		}
		if c.Op == "contains" && (x.Op == "contains" || x.Op == "eq" || x.Op == "prefix") && strings.Contains(have, want) {
			return true
		}
	}
	return false
}

func threshold(r Rule) (int, Duration) {
	if r.Window <= 0 {
		r.Window = Duration(5 * time.Minute)
	}
	return max(r.Count, 1), r.Window
}
