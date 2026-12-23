// Package kb is the log reference library: real log formats extracted from each vendor's official system log reference.
//
// Only factual fields are kept: module, severity, mnemonic, message template, example, and source (document link).
// Explanations and recommended actions in vendor manuals are the vendor's copyrighted text and are not kept; our own notes are written by us.
// The data is generated from the official documents by the scripts under scripts/kb and is not hand-edited afterwards (edits would be lost on the next generation).
package kb

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/*.json
var files embed.FS

// Source is one official document.
type Source struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Title   string `json:"title"`
	Entries int    `json:"entries"`
}

// Message is one log format in the library.
type Message struct {
	Vendor    string   `json:"vendor"`
	Module    string   `json:"module"`
	Mnemonic  string   `json:"mnemonic"`
	Severity  int      `json:"severity"`
	Templates []string `json:"templates"` // message templates; [STRING] and the like are variable slots
	Example   string   `json:"example"`
	Docs      []string `json:"docs"` // source document IDs, see Source

	// The fields below are for "keyword" entries (logs without mnemonics, such as Linux and databases).
	// For these, Module is the program name (kernel, systemd, sshd, ...) and Mnemonic is a stable short name we assign.
	Kind   string `json:"kind,omitempty"`   // "keyword"; empty means a vendor mnemonic entry
	Event  string `json:"event,omitempty"`  // event-library event it should trigger; empty means none
	Source string `json:"source,omitempty"` // source link for keyword entries
	Benign bool   `json:"benign,omitempty"` // common but harmless log (e.g. hard resetting link at boot)
	Note   string `json:"note,omitempty"`   // a one-line note written by us
}

// Keyword reports whether this is a keyword entry.
func (m Message) Keyword() bool { return m.Kind == "keyword" }

type file struct {
	Vendor   string    `json:"vendor"`
	Sources  []Source  `json:"sources"`
	Messages []Message `json:"messages"`
}

// KB is the loaded reference library.
type KB struct {
	Sources  map[string][]Source // vendor -> documents
	Messages []Message
	idx      map[string]int // vendor/module/mnemonic -> index
	byMn     map[string][]int
}

var (
	once sync.Once
	kb   *KB
	err  error
)

// Default returns the built-in library (loaded on first call, then reused).
func Default() (*KB, error) {
	once.Do(func() { kb, err = load() })
	return kb, err
}

func load() (*KB, error) {
	ents, e := files.ReadDir("data")
	if e != nil {
		return nil, e
	}
	k := &KB{Sources: map[string][]Source{}, idx: map[string]int{}, byMn: map[string][]int{}}
	for _, en := range ents {
		raw, e := files.ReadFile("data/" + en.Name())
		if e != nil {
			return nil, e
		}
		var f file
		if e := json.Unmarshal(raw, &f); e != nil {
			return nil, fmt.Errorf("%s: %w", en.Name(), e)
		}
		k.Sources[f.Vendor] = f.Sources
		for _, m := range f.Messages {
			m.Vendor = f.Vendor
			key := strings.ToLower(m.Vendor + "/" + m.Module + "/" + m.Mnemonic)
			if _, dup := k.idx[key]; dup {
				return nil, fmt.Errorf("duplicate knowledge base entry: %s", key)
			}
			k.idx[key] = len(k.Messages)
			mn := strings.ToLower(m.Mnemonic)
			k.byMn[mn] = append(k.byMn[mn], len(k.Messages))
			k.Messages = append(k.Messages, m)
		}
	}
	return k, nil
}

// Lookup finds an exact match by vendor, module, and mnemonic.
func (k *KB) Lookup(vendor, module, mnemonic string) (Message, bool) {
	i, ok := k.idx[strings.ToLower(vendor+"/"+module+"/"+mnemonic)]
	if !ok {
		return Message{}, false
	}
	return k.Messages[i], true
}

// ByMnemonic looks up by mnemonic (any vendor, any module), for logs carrying no vendor information.
func (k *KB) ByMnemonic(mnemonic string) []Message {
	var out []Message
	for _, i := range k.byMn[strings.ToLower(mnemonic)] {
		out = append(out, k.Messages[i])
	}
	return out
}

// Source returns a document source.
func (k *KB) Source(vendor, id string) (Source, bool) {
	for _, s := range k.Sources[vendor] {
		if s.ID == id {
			return s, true
		}
	}
	return Source{}, false
}

// Vendors returns the vendors covered.
func (k *KB) Vendors() []string {
	var v []string
	for x := range k.Sources {
		v = append(v, x)
	}
	sort.Strings(v)
	return v
}
