package kb

import (
	"regexp"
	"sort"
	"strings"
)

// Hit is the runtime explanation returned when a log line matches a KB entry.
type Hit struct {
	Vendor   string `json:"vendor"`
	Module   string `json:"module"`
	Mnemonic string `json:"mnemonic"`
	Severity int    `json:"severity"`
	Event    string `json:"event,omitempty"`
	Benign   bool   `json:"benign,omitempty"`
	Note     string `json:"note,omitempty"`
	DocTitle string `json:"doc_title,omitempty"`
	DocURL   string `json:"doc_url,omitempty"`
}

type compiledEntry struct {
	msgIndex int
	anchors  [][]string // per-template ordered lowercase literal fragments
	score    int        // total literal length of the most specific template
}

var (
	reSlot = regexp.MustCompile(`\[[A-Za-z0-9_|./:-]+\]|<[^>]+>|\$\{[A-Za-z0-9_]+\}`)
	rePID  = regexp.MustCompile(`\[\d+\]:`)
)

func compileTemplate(tpl string) ([]string, int) {
	parts := reSlot.Split(tpl, -1)
	var out []string
	score := 0
	for _, p := range parts {
		// Split CSV-formatted templates (e.g. Palo Alto "SYSTEM,routing,routed-BGP...,high,BGP peer") into ordered anchors
		if strings.Count(p, ",") >= 2 {
			for _, tok := range strings.Split(p, ",") {
				tok = strings.ToLower(strings.Trim(strings.TrimSpace(tok), ".,"))
				if len(tok) >= 2 {
					out = append(out, tok)
					score += len(tok)
				}
			}
			continue
		}
		p = strings.ToLower(strings.Trim(strings.TrimSpace(p), ".,"))
		if len(p) < 2 {
			continue
		}
		out = append(out, p)
		score += len(p)
	}
	return out, score
}

func matchOrdered(haystack string, anchors []string) bool {
	if len(anchors) == 0 {
		return false
	}
	pos := 0
	for _, a := range anchors {
		idx := strings.Index(haystack[pos:], a)
		if idx < 0 {
			return false
		}
		pos += idx + len(a)
	}
	return true
}

func (k *KB) buildHit(m Message) Hit {
	h := Hit{
		Vendor:   m.Vendor,
		Module:   m.Module,
		Mnemonic: m.Mnemonic,
		Severity: m.Severity,
		Event:    m.Event,
		Benign:   m.Benign,
		Note:     m.Note,
		DocURL:   m.Source,
	}
	if len(m.Docs) > 0 {
		if src, ok := k.Source(m.Vendor, m.Docs[0]); ok {
			h.DocTitle = src.Title
			if src.URL != "" {
				h.DocURL = src.URL
			}
		}
	}
	return h
}

func (k *KB) initMatchers() {
	if k.byVendor != nil {
		return
	}
	k.byVendor = map[string][]compiledEntry{}
	for idx, m := range k.Messages {
		ce := compiledEntry{msgIndex: idx}
		for _, tpl := range m.Templates {
			anc, sc := compileTemplate(tpl)
			if len(anc) > 0 {
				ce.anchors = append(ce.anchors, anc)
				if sc > ce.score {
					ce.score = sc
				}
			}
		}
		if len(ce.anchors) > 0 {
			v := strings.ToLower(m.Vendor)
			k.byVendor[v] = append(k.byVendor[v], ce)
		}
	}
	for v := range k.byVendor {
		sort.Slice(k.byVendor[v], func(i, j int) bool {
			return k.byVendor[v][i].score > k.byVendor[v][j].score
		})
	}
}

// Match looks up the best KB explanation for a parsed syslog message.
// Fast paths: O(1) exact vendor/module/mnemonic -> cisco-family fallback -> mnemonic index -> vendor-scoped template match.
func (k *KB) Match(vendor, module, mnemonic, text string) (Hit, bool) {
	v := strings.ToLower(strings.TrimSpace(vendor))
	mod := strings.TrimSpace(module)
	mn := strings.TrimSpace(mnemonic)

	// 1. Exact vendor + module + mnemonic
	if v != "" && mod != "" && mn != "" {
		if m, ok := k.Lookup(v, mod, mn); ok {
			return k.buildHit(m), true
		}
		// Cisco-style %FAC-SEV-MNEM: is shared by Cisco, Arista, and Ruijie
		if v == "cisco" {
			for _, alt := range []string{"arista", "ruijie"} {
				if m, ok := k.Lookup(alt, mod, mn); ok {
					return k.buildHit(m), true
				}
			}
		}
	}

	// 2. Mnemonic-only O(1) lookup (covers FortiGate logid, F5 hex IDs, Dell EEMI codes, Palo Alto SYSTEM events, etc.)
	if mn != "" {
		for _, cand := range []string{mn, strings.ReplaceAll(mn, "-", "_")} {
			if hits := k.ByMnemonic(cand); len(hits) > 0 {
				if v != "" {
					for _, m := range hits {
						if strings.EqualFold(m.Vendor, v) {
							return k.buildHit(m), true
						}
					}
				}
				return k.buildHit(hits[0]), true
			}
		}
	}

	// 3. Vendor-scoped ordered template match (scans only the single matched vendor's entries)
	if text != "" {
		norm := strings.ToLower(rePID.ReplaceAllString(text, ":"))
		searchVendors := []string{v}
		if v == "" {
			searchVendors = []string{"linux", "hp"}
		}
		for _, sv := range searchVendors {
			for _, ce := range k.byVendor[sv] {
				for _, anc := range ce.anchors {
					if matchOrdered(norm, anc) {
						return k.buildHit(k.Messages[ce.msgIndex]), true
					}
				}
			}
		}
	}
	return Hit{}, false
}

// Stats returns the number of KB entries per vendor.
func (k *KB) Stats() map[string]int {
	out := map[string]int{}
	for _, m := range k.Messages {
		out[m.Vendor]++
	}
	return out
}

// Search filters KB entries by optional vendor and case-insensitive substring query.
func (k *KB) Search(vendor, query string, limit int) []Hit {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	v := strings.ToLower(strings.TrimSpace(vendor))
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]Hit, 0, min(limit, 32))
	for _, m := range k.Messages {
		if v != "" && !strings.EqualFold(m.Vendor, v) {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(m.Module), q) &&
				!strings.Contains(strings.ToLower(m.Mnemonic), q) &&
				!strings.Contains(strings.ToLower(m.Note), q) &&
				!strings.Contains(strings.ToLower(m.Example), q) &&
				!strings.Contains(strings.ToLower(m.Event), q) {
				continue
			}
		}
		out = append(out, k.buildHit(m))
		if len(out) >= limit {
			break
		}
	}
	return out
}
