package rules

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/githubflyideas/logbell/internal/kb"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// "Create a rule from a log line": split one log line into conditions the user can tick (device, module, event, fields, keywords),
// and the page assembles a rule from them, like a mail client's "create rule from this message". Keywords use contains conditions, not assembled regexes, so there are no escaping issues.

// MaxSuggestKeywords caps the number of keywords offered to the page.
const MaxSuggestKeywords = 40

// Keyword is one word from the message body. Variable means it likely differs every time (contains digits: IP, port, sequence number) and should not be ticked by default.
type Keyword struct {
	Text     string `json:"text"`
	Variable bool   `json:"variable"`
}

// SuggestField is one field extracted from a log line.
type SuggestField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Suggestion holds all candidate conditions from one log line for building a rule.
type Suggestion struct {
	Host     string         `json:"host"`   // Device name; source IP when there is none
	Source   string         `json:"source"` // Source IP
	Vendor   string         `json:"vendor,omitempty"`
	Module   string         `json:"module,omitempty"`
	Mnemonic string         `json:"mnemonic,omitempty"`
	Severity int            `json:"severity"`
	Level    string         `json:"level"`
	Events   []string       `json:"events"`
	Fields   []SuggestField `json:"fields"`
	Keywords []Keyword      `json:"keywords"`
	Message  string         `json:"message"`      // The text of the log without its header, for picking words
	Name     string         `json:"name"`         // Suggested rule name
	KB       *kb.Hit        `json:"kb,omitempty"` // Matched vendor KB explanation (includes benign flag and official doc link)
}

// Suggest splits one log line.
func Suggest(m syslog.Message) Suggestion {
	s := Suggestion{Host: m.Host, Source: m.Source, Vendor: m.Vendor, Module: m.Module, Mnemonic: m.Mnemonic,
		Severity: m.Severity, Level: m.Level, Message: m.Message, Events: append([]string{}, m.Events...), Fields: []SuggestField{}, Keywords: []Keyword{}}
	if s.Host == "" {
		s.Host = m.Source
	}
	names := make([]string, 0, len(m.Fields))
	for k, v := range m.Fields {
		if v != "" && utf8.RuneCountInString(v) <= 80 {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		s.Fields = append(s.Fields, SuggestField{k, m.Fields[k]})
	}
	text := m.Message
	if text == "" {
		text = m.Raw
	}
	seen := map[string]bool{}
	for _, w := range strings.Fields(text) {
		w = strings.TrimFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		if utf8.RuneCountInString(w) < 2 || strings.ContainsAny(w, `()[]",;`) {
			continue
		}
		low := strings.ToLower(w)
		if seen[low] {
			continue
		}
		seen[low] = true
		s.Keywords = append(s.Keywords, Keyword{Text: w, Variable: strings.IndexFunc(w, unicode.IsDigit) >= 0})
		if len(s.Keywords) == MaxSuggestKeywords {
			break
		}
	}
	s.Name = suggestName(s)
	if lib, err := kb.Default(); err == nil {
		if hit, ok := lib.Match(m.Vendor, m.Module, m.Mnemonic, m.Raw); ok {
			s.KB = &hit
		}
	}
	return s
}

func suggestName(s Suggestion) string {
	switch {
	case len(s.Events) > 0 && syslog.KnownEvent(s.Events[0]) && s.Events[0] != "crit_or_above" && s.Events[0] != "error_or_above":
		return syslog.EventName(s.Events[0])
	case s.Mnemonic != "":
		return s.Module + "/" + s.Mnemonic
	}
	var fixed []string
	for _, k := range s.Keywords {
		if !k.Variable && len(fixed) < 3 {
			fixed = append(fixed, k.Text)
		}
	}
	switch {
	case len(fixed) > 0:
		return strings.Join(fixed, " ")
	case s.Module != "":
		return s.Module
	}
	return "New rule"
}
