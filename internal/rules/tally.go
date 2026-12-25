package rules

import "time"

// tally counts hits within a sliding window in bounded memory: hits closer together than a thousandth of the
// window share one entry. A log storm of millions of lines then takes a few kilobytes per group, and a hit
// leaves the count at most that much early.
type tally struct {
	spans []span
	n     int // sum of spans
}

type span struct {
	at time.Time // first hit
	n  int
}

func (c *tally) add(now time.Time, window time.Duration) {
	c.n++
	if i := len(c.spans) - 1; i >= 0 && now.Sub(c.spans[i].at) < window/1000 {
		c.spans[i].n++
		return
	}
	c.spans = append(c.spans, span{now, 1})
}

func (c *tally) prune(cut time.Time) {
	i := 0
	for ; i < len(c.spans) && c.spans[i].at.Before(cut); i++ {
		c.n -= c.spans[i].n
	}
	c.spans = c.spans[i:]
}

// idle reports whether nothing was counted for the given time.
func (c *tally) idle(now time.Time, d time.Duration) bool {
	return len(c.spans) == 0 || now.Sub(c.spans[len(c.spans)-1].at) > d
}

// sample is a log line kept to be shown with an alert.
type sample struct {
	at  time.Time
	raw string
}

// lines returns the samples that are not older than cut.
func lines(ss []sample, cut time.Time) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !s.at.Before(cut) {
			out = append(out, s.raw)
		}
	}
	return out
}
