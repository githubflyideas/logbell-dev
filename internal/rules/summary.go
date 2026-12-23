package rules

import (
	"fmt"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// fieldNames gives plain-language names for condition/grouping fields, kept in sync with the web UI's FIELDS; names not in the table are used as-is.
var fieldNames = map[string]string{
	"interface": "Port", "port_desc": "Port description", "state": "State", "src_ip": "Source IP",
	"user": "User name", "status": "HTTP status", "host": "Device", "source": "Source address",
	"vendor": "Vendor", "module": "Module", "mnemonic": "Mnemonic", "level": "Level",
	"severity": "Severity", "message": "Message", "input": "Received via",
}

func fieldName(f string) string {
	if n, ok := fieldNames[f]; ok {
		return n
	}
	return f
}

// humanDuration renders a duration in plain language (seconds/minutes/hours).
func humanDuration(d Duration) string {
	v := time.Duration(d)
	switch {
	case v <= 0:
		return "0 seconds"
	case v < time.Minute:
		return fmt.Sprintf("%d seconds", int(v.Seconds()))
	case v < time.Hour:
		if v%time.Minute == 0 {
			return fmt.Sprintf("%d minutes", int(v.Minutes()))
		}
		return fmt.Sprintf("%d min %d s", int(v.Minutes()), int(v.Seconds())%60)
	case v%time.Hour == 0:
		return fmt.Sprintf("%d hours", int(v.Hours()))
	default:
		return fmt.Sprintf("%d h %d min", int(v.Hours()), int(v.Minutes())%60)
	}
}

var severityNames = map[string]string{"critical": "Critical", "warning": "Warning", "info": "Info"}

// Summary renders a rule's logic in plain language, generated directly from the Rule struct so it always matches the actual logic.
// Example: event, per-device+port counting, alert on first occurrence, group cooldown only when set, warning severity.
func Summary(r Rule) string {
	var parts []string
	if len(r.Events) > 0 {
		names := make([]string, len(r.Events))
		for i, e := range r.Events {
			names[i] = "\"" + syslog.EventName(e) + "\""
		}
		parts = append(parts, "event "+strings.Join(names, " or "))
	}
	if r.Match != "" {
		parts = append(parts, "text matches regex "+r.Match)
	}
	if r.Exclude != "" {
		parts = append(parts, "excluding matches of "+r.Exclude+" logs")
	}
	if r.Module != "" {
		parts = append(parts, "module is "+r.Module)
	}
	if r.Mnemonic != "" {
		parts = append(parts, "mnemonic is "+r.Mnemonic)
	}
	if r.MaxSeverity != nil {
		parts = append(parts, fmt.Sprintf("severity ≤ %d (0 is most severe)", *r.MaxSeverity))
	}
	if len(r.Hosts) > 0 {
		parts = append(parts, "only devices "+strings.Join(r.Hosts, ", "))
	}
	if len(r.Conds) > 0 {
		cs := make([]string, len(r.Conds))
		for i, c := range r.Conds {
			op := Ops[c.Op]
			if op == "" {
				op = c.Op
			}
			if c.Op == "exists" || c.Op == "nexists" {
				cs[i] = fieldName(c.Field) + " " + op
			} else {
				cs[i] = fieldName(c.Field) + " " + op + " \"" + c.Value + "\""
			}
		}
		joiner := ", and "
		if r.Logic == "any" {
			joiner = ", or "
		}
		parts = append(parts, "field conditions: "+strings.Join(cs, joiner))
	}

	if r.Mode == "drop" {
		parts = append(parts, "Drop mode: matching logs are discarded and are not archived, stored or alerted")
		return strings.Join(parts, "; ")
	}

	// Grouping
	group := "counted per device"
	switch r.GroupBy {
	case "source":
		group = "counted per source address"
	case "none":
		group = "counted across all devices"
	}
	if len(r.GroupFields) > 0 {
		fs := make([]string, len(r.GroupFields))
		for i, f := range r.GroupFields {
			fs[i] = fieldName(f)
		}
		group += ", further split by " + strings.Join(fs, ", ") + ""
	}
	parts = append(parts, group)

	// Trigger
	switch {
	case r.Absent > 0:
		parts = append(parts, "after being seen, more than "+humanDuration(r.Absent)+" without recurring raises one alert")
	case r.RatioPct > 0:
		base := "all logs of the group"
		if len(r.RatioBase) > 0 {
			names := make([]string, len(r.RatioBase))
			for i, e := range r.RatioBase {
				names[i] = "\"" + syslog.EventName(e) + "\""
			}
			base = strings.Join(names, " or ")
		}
		s := fmt.Sprintf("alert when, within %s, matches make up at least %[3]g%% of %[2]s", humanDuration(r.Window), base, r.RatioPct)
		if r.RatioMin > 0 {
			s += fmt.Sprintf(" (evaluated only with at least %d entries)", r.RatioMin)
		}
		parts = append(parts, s)
	case r.Count > 1:
		parts = append(parts, fmt.Sprintf("alert when it occurs at least %[2]d times within %[1]s", humanDuration(r.Window), r.Count))
	default:
		parts = append(parts, "alert on the first occurrence")
	}
	if r.Absent <= 0 && r.Cooldown > 0 {
		parts = append(parts, "after triggering, the same group is silent for "+humanDuration(r.Cooldown))
	}
	if sev, ok := severityNames[r.Severity]; ok {
		parts = append(parts, "severity: "+sev)
	}
	if r.Mode == "shadow" {
		parts = append(parts, "Shadow mode: record only, no notification")
	}
	return strings.Join(parts, "; ")
}
