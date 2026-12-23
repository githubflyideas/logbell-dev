package syslog

import (
	"sort"
	"sync"
	"time"
)

// Recognized reports whether a log format was recognized: a standard header, a vendor format, or an event-catalog hit suffices.
// Unrecognized logs are still stored and take part in keyword rules; they just cannot match by field or event, and need parsing added.
func (m *Message) Recognized() bool {
	return m.Known || m.Vendor != "" || len(m.Events) > 0
}

// UnknownSource is the unrecognized-log statistics for one source.
type UnknownSource struct {
	Source string    `json:"source"`
	Host   string    `json:"host,omitempty"`
	Input  string    `json:"input,omitempty"`
	Count  int64     `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Sample []string  `json:"sample"` // last few originals, to help judge the format
}

const (
	unknownSources = 500 // maximum sources tracked; beyond it the longest-unseen is evicted
	unknownSamples = 5
	unknownLineMax = 2048
)

// Unrecognized counts unrecognized logs by source, with bounded memory.
type Unrecognized struct {
	mu  sync.Mutex
	src map[string]*UnknownSource
}

func NewUnrecognized() *Unrecognized { return &Unrecognized{src: map[string]*UnknownSource{}} }

// Add records one unrecognized log.
func (u *Unrecognized) Add(m Message) {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.src[m.Source]
	if s == nil {
		if len(u.src) >= unknownSources {
			u.evict()
		}
		s = &UnknownSource{Source: m.Source, First: m.Received}
		u.src[m.Source] = s
	}
	s.Count++
	s.Last, s.Input = m.Received, m.Input
	if m.Host != "" {
		s.Host = m.Host
	}
	line := m.Raw
	if len(line) > unknownLineMax {
		line = line[:unknownLineMax]
	}
	s.Sample = append(s.Sample, line)
	if len(s.Sample) > unknownSamples {
		s.Sample = s.Sample[len(s.Sample)-unknownSamples:]
	}
}

func (u *Unrecognized) evict() {
	var old string
	var t time.Time
	for k, s := range u.src {
		if old == "" || s.Last.Before(t) {
			old, t = k, s.Last
		}
	}
	delete(u.src, old)
}

// List returns per-source statistics, highest count first.
func (u *Unrecognized) List() []UnknownSource {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]UnknownSource, 0, len(u.src))
	for _, s := range u.src {
		c := *s
		c.Sample = append([]string(nil), s.Sample...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// Reset clears the statistics (observe afresh after adding parsing rules).
func (u *Unrecognized) Reset() {
	u.mu.Lock()
	u.src = map[string]*UnknownSource{}
	u.mu.Unlock()
}
