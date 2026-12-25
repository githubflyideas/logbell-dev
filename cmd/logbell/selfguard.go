package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// selfRule is the rule name of alerts Logbell raises about itself.
const selfRule = "Logbell itself"

// selfCounters are Logbell's own loss counters, all cumulative since startup.
type selfCounters struct {
	KernelDropped int64 // UDP packets the system discarded because they arrived too fast
	RecvDropped   int64 // logs dropped because the processing queue was full
	StoreDropped  int64 // logs dropped because database writes could not keep up
	StoreErrors   int64 // failed database writes
	ArchiveErrors int64 // failed archive writes
}

// selfGuard turns growth in the loss counters into an alert, so the people who
// get Logbell's alerts also learn when Logbell itself is losing logs. /healthz
// already shows the counters, but only to a monitor that polls it; this pushes.
// One alert when losses start, nothing more while they continue, and one
// "recovered" alert after a full check with no new losses.
type selfGuard struct {
	prev    selfCounters
	started bool
	losing  bool
	since   selfCounters // counters when the current losses started
}

// check compares c with the previous call. It returns the alert to raise, if any.
func (g *selfGuard) check(now time.Time, c selfCounters) *rules.Alert {
	if !g.started {
		g.prev, g.started = c, true
		return nil
	}
	prev := g.prev
	g.prev = c
	grew := c.KernelDropped > prev.KernelDropped || c.RecvDropped > prev.RecvDropped || c.StoreDropped > prev.StoreDropped ||
		c.StoreErrors > prev.StoreErrors || c.ArchiveErrors > prev.ArchiveErrors
	a := &rules.Alert{Time: now, Rule: selfRule, Key: "this host", Count: 1, Window: "-", Source: "system"}
	switch {
	case grew && !g.losing:
		g.losing, g.since = true, prev
		a.Level, a.Severity = "crit", "critical"
		a.Text = "Logbell is losing logs or failing to write: " + describeLoss(prev, c) + ". Check the System page of the console or /healthz for the cause."
	case !grew && g.losing:
		g.losing = false
		a.Level, a.Severity, a.Recovered = "info", "info", true
		a.Text = "Logbell has recovered: no new loss or write failure in the last minute. Totals during this incident: " + describeLoss(g.since, c) + "."
	default:
		return nil
	}
	a.Message = a.Text
	return a
}

func describeLoss(from, to selfCounters) string {
	var parts []string
	if n := to.KernelDropped - from.KernelDropped; n > 0 {
		parts = append(parts, fmt.Sprintf("%d UDP packets discarded by the system because its receive buffer was full (raise net.core.rmem_max)", n))
	}
	add := func(n int64, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d lines", what, n))
		}
	}
	add(to.RecvDropped-from.RecvDropped, "dropped, receive queue full")
	add(to.StoreDropped-from.StoreDropped, "dropped, disk writes too slow")
	if n := to.StoreErrors - from.StoreErrors; n > 0 {
		parts = append(parts, fmt.Sprintf("%d database write failures", n))
	}
	if n := to.ArchiveErrors - from.ArchiveErrors; n > 0 {
		parts = append(parts, fmt.Sprintf("%d archive write failures", n))
	}
	return strings.Join(parts, ", ")
}
