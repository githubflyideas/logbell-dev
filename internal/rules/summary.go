package rules

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// fieldNames gives plain-language names for condition/grouping fields, kept in sync with the web UI's FIELDS; names not in the table are used as-is.
var fieldNames = map[string]string{
	"interface": "Port", "port_desc": "Port description", "state": "State", "src_ip": "Source IP",
	"user": "User name", "status": "HTTP status", "host": "Device", "source": "Source address",
	"vendor": "Vendor", "module": "Module", "mnemonic": "Mnemonic", "level": "Level",
	"severity": "Severity", "message": "Message", "raw": "Log text", "input": "Received via",
}

func fieldName(f string) string {
	if n, ok := fieldNames[f]; ok {
		return n
	}
	return f
}

// Phrase is one piece of a rule's description: an English sentence with {1}, {2}… for its values. The
// console looks the sentence up in its dictionary, so the description reads the same in every language.
type Phrase struct {
	Text  string `json:"t,omitempty"`
	Args  []any  `json:"a,omitempty"` // a string is shown as it is; a Phrase is a part of its own
	Field string `json:"f,omitempty"` // instead of Text: a log field, which the console shows by its own name
}

func say(text string, args ...any) Phrase { return Phrase{Text: text, Args: args} }

// String is the phrase in English.
func (p Phrase) String() string {
	if p.Field != "" {
		return fieldName(p.Field)
	}
	var pairs []string
	for i, a := range p.Args {
		pairs = append(pairs, fmt.Sprintf("{%d}", i+1), fmt.Sprint(a))
	}
	return strings.NewReplacer(pairs...).Replace(p.Text)
}

// join puts phrases into one: "{1} or {2}" makes "a or b or c" of a, b and c.
func join(with string, ps []Phrase) Phrase {
	all := ps[0]
	for _, p := range ps[1:] {
		all = say(with, all, p)
	}
	return all
}

func eventNames(ids []string) Phrase {
	names := make([]Phrase, len(ids))
	for i, e := range ids {
		names[i] = say(`"{1}"`, say(syslog.EventName(e)))
	}
	return join("{1} or {2}", names)
}

// humanDuration renders a duration in plain language (seconds/minutes/hours).
func humanDuration(d Duration) Phrase {
	v := time.Duration(d)
	switch n := strconv.Itoa; {
	case v <= 0:
		return say("{1} seconds", "0")
	case v < time.Minute:
		return say("{1} seconds", n(int(v.Seconds())))
	case v < time.Hour:
		if v%time.Minute == 0 {
			return say("{1} minutes", n(int(v.Minutes())))
		}
		return say("{1} min {2} s", n(int(v.Minutes())), n(int(v.Seconds())%60))
	case v%time.Hour == 0:
		return say("{1} hours", n(int(v.Hours())))
	default:
		return say("{1} h {2} min", n(int(v.Hours())), n(int(v.Minutes())%60))
	}
}

var severityNames = map[string]string{"critical": "Critical", "warning": "Warning", "info": "Info"}

// Summary renders a rule's logic in plain English, see Explain.
func Summary(r Rule) string {
	parts := Explain(r)
	text := make([]string, len(parts))
	for i, p := range parts {
		text[i] = p.String()
	}
	return strings.Join(text, "; ")
}

// Explain puts a rule's logic into plain words, generated directly from the Rule struct so it always matches the actual logic.
// Example: event, per-device+port counting, alert on first occurrence, group cooldown only when set, warning severity.
func Explain(r Rule) []Phrase {
	var parts []Phrase
	if len(r.Events) > 0 {
		parts = append(parts, say("event {1}", eventNames(r.Events)))
	}
	if r.Match != "" {
		parts = append(parts, say("text matches regex {1}", r.Match))
	}
	if r.Exclude != "" {
		parts = append(parts, say("excluding logs that match {1}", r.Exclude))
	}
	if r.Module != "" {
		parts = append(parts, say("module is {1}", r.Module))
	}
	if r.Mnemonic != "" {
		parts = append(parts, say("mnemonic is {1}", r.Mnemonic))
	}
	if r.MaxSeverity != nil {
		parts = append(parts, say("severity ≤ {1} (0 is most severe)", strconv.Itoa(*r.MaxSeverity)))
	}
	if len(r.Hosts) > 0 {
		parts = append(parts, say("only devices {1}", strings.Join(r.Hosts, ", ")))
	}
	if len(r.Conds) > 0 {
		cs := make([]Phrase, len(r.Conds))
		for i, c := range r.Conds {
			op := say(cmp.Or(Ops[c.Op], c.Op))
			if c.Op == "exists" || c.Op == "nexists" {
				cs[i] = say("{1} {2}", Phrase{Field: c.Field}, op)
			} else {
				cs[i] = say(`{1} {2} "{3}"`, Phrase{Field: c.Field}, op, c.Value)
			}
		}
		joiner := "{1}, and {2}"
		if r.Logic == "any" {
			joiner = "{1}, or {2}"
		}
		parts = append(parts, say("field conditions: {1}", join(joiner, cs)))
	}

	if r.Mode == "drop" {
		return append(parts, say("Drop mode: matching logs are discarded and are not archived, stored or alerted"))
	}

	// Grouping
	group := say("counted per device")
	switch r.GroupBy {
	case "source":
		group = say("counted per source address")
	case "none":
		group = say("counted across all devices")
	}
	if len(r.GroupFields) > 0 {
		fs := make([]Phrase, len(r.GroupFields))
		for i, f := range r.GroupFields {
			fs[i] = Phrase{Field: f}
		}
		group = say("{1}, further split by {2}", group, join("{1}, {2}", fs))
	}
	parts = append(parts, group)

	// Trigger
	switch {
	case r.Absent > 0:
		parts = append(parts, say("after being seen, more than {1} without recurring raises one alert", humanDuration(r.Absent)))
	case r.RatioPct > 0:
		base := say("all logs of the group")
		if len(r.RatioBase) > 0 {
			base = eventNames(r.RatioBase)
		}
		ratio := say("alert when, within {1}, matches make up at least {2}% of {3}", humanDuration(r.Window), fmt.Sprintf("%g", r.RatioPct), base)
		if r.RatioMin > 0 {
			ratio = say("{1} (evaluated only with at least {2} entries)", ratio, strconv.Itoa(r.RatioMin))
		}
		parts = append(parts, ratio)
	case r.Count > 1:
		parts = append(parts, say("alert when it occurs at least {1} times within {2}", strconv.Itoa(r.Count), humanDuration(r.Window)))
	default:
		parts = append(parts, say("alert on the first occurrence"))
	}
	if r.Absent <= 0 && r.Cooldown > 0 {
		parts = append(parts, say("after triggering, the same group is silent for {1}", humanDuration(r.Cooldown)))
	}
	if sev, ok := severityNames[r.Severity]; ok {
		parts = append(parts, say("severity: {1}", say(sev)))
	}
	switch {
	case r.Mode == "shadow":
		parts = append(parts, say("Shadow mode: record only, no notification"))
	case r.NotifyUp:
		parts = append(parts, say("also notifies when it is over"))
	}
	return parts
}
