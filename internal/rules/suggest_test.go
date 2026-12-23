package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func parse(line string) syslog.Message { return syslog.Parse(line, "10.0.0.9", time.Now()) }

func kw(s Suggestion) map[string]bool {
	out := map[string]bool{}
	for _, k := range s.Keywords {
		out[k.Text] = k.Variable
	}
	return out
}

func TestSuggestFromVendorLog(t *testing.T) {
	s := Suggest(parse("<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent"))
	if s.Host != "sw1" || s.Source != "10.0.0.9" || s.Module != "BGP" || s.Mnemonic != "ADJCHANGE" {
		t.Fatalf("basic info: %+v", s)
	}
	if len(s.Events) == 0 || s.Events[0] != "bgp_down" {
		t.Fatalf("should surface event bgp_down: %v", s.Events)
	}
	k := kw(s)
	if v, ok := k["Down"]; !ok || v {
		t.Errorf("Down is a fixed word: %v", k)
	}
	if v, ok := k["10.0.0.1"]; !ok || !v {
		t.Errorf("IP should be marked variable: %v", k)
	}
	if s.Name == "" || !strings.Contains(s.Name, "BGP") {
		t.Errorf("suggested name: %q", s.Name)
	}
}

func TestSuggestFieldsAndPlainText(t *testing.T) {
	s := Suggest(parse("<38>Dec  4 10:00:00 srv sshd[11]: Failed password for invalid user oracle from 203.0.113.5 port 51234 ssh2"))
	got := map[string]string{}
	for _, f := range s.Fields {
		got[f.Name] = f.Value
	}
	if got["user"] != "oracle" || got["src_ip"] != "203.0.113.5" {
		t.Fatalf("fields: %v", got)
	}
	if s.Module != "sshd" || s.Mnemonic != "" {
		t.Errorf("sshd has no mnemonic: %+v", s)
	}
	k := kw(s)
	for _, w := range []string{"Failed", "password", "invalid", "user", "oracle"} {
		if _, ok := k[w]; !ok {
			t.Errorf("missing keyword %q: %v", w, k)
		}
	}
	if !k["51234"] || !k["ssh2"] {
		t.Errorf("a word containing digits should be marked variable: %v", k)
	}
}

func TestSuggestKeywordsCleanAndBounded(t *testing.T) {
	s := Suggest(syslog.Message{Message: `error: (disk) "full", disk FULL; [sda1] a x ` + strings.Repeat("word ", 5) + strings.Repeat("u1 ", 100), Source: "1.1.1.1"})
	seen := map[string]int{}
	for _, k := range s.Keywords {
		seen[strings.ToLower(k.Text)]++
		if len([]rune(k.Text)) < 2 {
			t.Errorf("too-short words should be dropped: %q", k.Text)
		}
		if strings.ContainsAny(k.Text, `()[]",;`) {
			t.Errorf("punctuation around a word should be stripped: %q", k.Text)
		}
	}
	if seen["disk"] != 1 || seen["full"] != 1 || seen["word"] != 1 {
		t.Errorf("deduplication should be case-insensitive: %v", seen)
	}
	if len(s.Keywords) > MaxSuggestKeywords {
		t.Errorf("at most %d keywords: %d", MaxSuggestKeywords, len(s.Keywords))
	}
	// Use the source IP when there is no hostname
	if s.Host != "1.1.1.1" {
		t.Errorf("with no hostname it should fall back to the source IP: %q", s.Host)
	}
}

func TestSuggestEmptyMessage(t *testing.T) {
	s := Suggest(syslog.Message{Source: "1.1.1.1"})
	if len(s.Keywords) != 0 || s.Name == "" {
		t.Fatalf("an empty log should still yield a usable name: %+v", s)
	}
}

// Keywords are deduplicated case-insensitively; pure punctuation and empty words are dropped; words with digits are marked variable and unticked by default in the UI.
func TestSuggestKeywordHygiene(t *testing.T) {
	s := Suggest(parse("<38>Dec  4 10:00:00 web01 app[7]: Error error ERROR -- (retry 3) , ... timeout!"))
	got := kw(s)
	n := 0
	for text := range got {
		if strings.EqualFold(text, "error") {
			n++
		}
		if strings.Trim(text, " ,.-()!") == "" {
			t.Errorf("pure punctuation must not be collected: %q", text)
		}
	}
	if n != 1 {
		t.Errorf("error should appear only once: %v", got)
	}
	if v, ok := got["timeout"]; !ok || v {
		t.Errorf("timeout should be a stable word: %v", got)
	}
	if v, ok := got["3"]; ok && !v {
		t.Errorf("a word with digits should be marked variable: %v", got)
	}
}

// An empty message does not panic and yields no keywords.
func TestSuggestNoContentNoKeywords(t *testing.T) {
	s := Suggest(parse("<38>Dec  4 10:00:00 web01 app[7]:"))
	if len(s.Keywords) != 0 {
		t.Errorf("no content means no keywords: %v", s.Keywords)
	}
	if s.Host != "web01" {
		t.Errorf("host should still be recognised: %+v", s)
	}
}
