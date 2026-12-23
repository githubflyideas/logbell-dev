package notify

// Uptime Kuma body-template syntax, so a template pasted from Uptime Kuma
// renders with real values instead of being sent verbatim:
//   {% if heartbeatJSON.status == 1 %}up{% else %}down{% endif %}
//   {{ monitorJSON.name }} {{ monitorJSON.type }} {{ monitorJSON.hostname }}
//   {{ heartbeatJSON.msg }} {{ heartbeatJSON.localDateTime }} {{ msg }}
// heartbeatJSON.status is 1 for a recovery alert and 0 otherwise, matching
// Uptime Kuma (1 = up, 0 = down). monitorJSON.name is the rule name,
// monitorJSON.hostname the device name/address, heartbeatJSON.msg the
// alert detail.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var kumaTag = regexp.MustCompile(`\{%\s*(if|else|endif)\b([^%]*?)%\}`)

// renderKumaIf evaluates {% if %}/{% else %}/{% endif %} blocks (nesting
// allowed) against vars. A malformed template is returned unchanged here;
// validateKumaTemplate rejects it at save/test time with a plain hint.
func renderKumaIf(tmpl string, vars map[string]string) string {
	out, _, err := evalKuma(tmpl, vars)
	if err != nil {
		return tmpl
	}
	return out
}

func validateKumaTemplate(tmpl string) error {
	if !strings.Contains(tmpl, "{%") {
		return nil
	}
	_, rest, err := evalKuma(tmpl, map[string]string{"heartbeatJSON.status": "0"})
	if err != nil {
		return err
	}
	if rest != "" {
		return fmt.Errorf("the body template has a {%% if %%} without a matching {%% endif %%}")
	}
	return nil
}

// evalKuma renders until an unmatched {% else %}/{% endif %}, returning the
// rendered text and the unconsumed remainder starting at that tag.
func evalKuma(s string, vars map[string]string) (string, string, error) {
	var b strings.Builder
	for {
		loc := kumaTag.FindStringSubmatchIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String(), "", nil
		}
		kind := s[loc[2]:loc[3]]
		if kind == "else" || kind == "endif" {
			b.WriteString(s[:loc[0]])
			return b.String(), s[loc[0]:], nil
		}
		b.WriteString(s[:loc[0]])
		cond := strings.TrimSpace(s[loc[4]:loc[5]])
		rest := s[loc[1]:]
		then, rest, err := evalKuma(rest, vars)
		if err != nil {
			return "", "", err
		}
		var otherwise string
		if strings.HasPrefix(rest, "{%") {
			m := kumaTag.FindStringSubmatchIndex(rest)
			if m != nil && rest[m[2]:m[3]] == "else" {
				otherwise, rest, err = evalKuma(rest[m[1]:], vars)
				if err != nil {
					return "", "", err
				}
			}
		}
		m := kumaTag.FindStringSubmatchIndex(rest)
		if m == nil || rest[m[2]:m[3]] != "endif" {
			return "", "", fmt.Errorf("the body template has a {%% if %%} without a matching {%% endif %%}")
		}
		if evalKumaCond(cond, vars) {
			b.WriteString(then)
		} else {
			b.WriteString(otherwise)
		}
		s = rest[m[1]:]
	}
}

var kumaCond = regexp.MustCompile(`^([A-Za-z0-9_.]+)\s*(==|!=|>=|<=|>|<)\s*(.+)$`)

// evalKumaCond evaluates "heartbeatJSON.status == 1", "!= 0", a bare
// variable (truthy), or a leading "not".
func evalKumaCond(cond string, vars map[string]string) bool {
	cond = strings.TrimSpace(cond)
	if strings.HasPrefix(cond, "not ") {
		return !evalKumaCond(strings.TrimSpace(cond[4:]), vars)
	}
	m := kumaCond.FindStringSubmatch(cond)
	if m == nil {
		return kumaTruthy(vars[cond])
	}
	left, op, right := vars[m[1]], m[2], strings.TrimSpace(m[3])
	right = strings.Trim(right, `'"`)
	if ln, err1 := strconv.ParseFloat(left, 64); err1 == nil {
		if rn, err2 := strconv.ParseFloat(right, 64); err2 == nil {
			switch op {
			case "==":
				return ln == rn
			case "!=":
				return ln != rn
			case ">":
				return ln > rn
			case "<":
				return ln < rn
			case ">=":
				return ln >= rn
			case "<=":
				return ln <= rn
			}
		}
	}
	switch op {
	case "==":
		return left == right
	case "!=":
		return left != right
	case ">":
		return left > right
	case "<":
		return left < right
	case ">=":
		return left >= right
	case "<=":
		return left <= right
	}
	return false
}

func kumaTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no":
		return false
	}
	return true
}
