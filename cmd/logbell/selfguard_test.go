package main

import (
	"strings"
	"testing"
	"time"
)

func TestSelfGuardAlertsOnceAndRecovers(t *testing.T) {
	var g selfGuard
	now := time.Now()
	if a := g.check(now, selfCounters{RecvDropped: 5}); a != nil {
		t.Fatalf("first check only records the baseline (losses before it are on /healthz): %+v", a)
	}
	if a := g.check(now, selfCounters{RecvDropped: 5}); a != nil {
		t.Fatalf("no growth, no alert: %+v", a)
	}
	a := g.check(now, selfCounters{RecvDropped: 9, StoreErrors: 2})
	if a == nil || a.Recovered || a.Severity != "critical" || a.Source != "system" {
		t.Fatalf("losses started: %+v", a)
	}
	if !strings.Contains(a.Text, "receive queue full: 4 lines") || !strings.Contains(a.Text, "2 database write failures") || strings.Contains(a.Text, "archive") {
		t.Fatalf("text = %q", a.Text)
	}
	if a := g.check(now, selfCounters{RecvDropped: 20, StoreErrors: 3, ArchiveErrors: 1}); a != nil {
		t.Fatalf("still losing: one alert per episode, got %+v", a)
	}
	r := g.check(now, selfCounters{RecvDropped: 20, StoreErrors: 3, ArchiveErrors: 1})
	if r == nil || !r.Recovered || r.Severity != "info" {
		t.Fatalf("recovery: %+v", r)
	}
	if !strings.Contains(r.Text, "receive queue full: 15 lines") || !strings.Contains(r.Text, "1 archive write failures") {
		t.Fatalf("recovery totals cover the whole episode: %q", r.Text)
	}
	if a := g.check(now, selfCounters{RecvDropped: 20, StoreErrors: 3, ArchiveErrors: 1}); a != nil {
		t.Fatalf("after recovery, quiet: %+v", a)
	}
	if a := g.check(now, selfCounters{RecvDropped: 20, StoreDropped: 1, StoreErrors: 3, ArchiveErrors: 1}); a == nil || a.Recovered {
		t.Fatalf("a new episode alerts again: %+v", a)
	}
}

// Packets the system discards never reach Logbell; losing them is still losing logs.
func TestSelfGuardReportsKernelDrops(t *testing.T) {
	var g selfGuard
	now := time.Now()
	g.check(now, selfCounters{KernelDropped: 7})
	a := g.check(now, selfCounters{KernelDropped: 12})
	if a == nil || !strings.Contains(a.Text, "5 UDP packets discarded by the system") || !strings.Contains(a.Text, "rmem_max") {
		t.Fatalf("%+v", a)
	}
}
