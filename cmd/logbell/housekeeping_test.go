package main

import (
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/archive"
	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// The once-a-minute checks run at their own second of the minute: the disk
// check at second 45 and the self check at second 50, whose first run only
// takes the baseline.
func TestHousekeepingSchedule(t *testing.T) {
	dir := t.TempDir()
	arch, err := archive.Open(dir, archive.Options{FreeSpace: func(string) (uint64, uint64, error) {
		return 15e9, 100e9, nil // 15% free: one low-space warning
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer arch.Close()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	users, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	tick := 0
	firstAt := map[string]int{}
	count := map[string]int{}
	smart := correlate.New(func(a rules.Alert) {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := firstAt[a.Rule]; !ok {
			firstAt[a.Rule] = tick
		}
		count[a.Rule]++
	})
	hk := &housekeeping{st: st, arch: arch, aud: aud, eng: rules.NewEngine(), smart: smart, users: users}
	now := time.Now()
	for ; tick < 120; tick++ {
		if tick == 60 {
			syslog.Stats.Dropped.Add(1) // a receive drop after the baseline
		}
		hk.tick(tick, now.Add(time.Duration(tick)*time.Second))
	}
	mu.Lock()
	defer mu.Unlock()
	var disk string
	for r := range firstAt {
		if r != selfRule {
			disk = r
		}
	}
	if disk == "" || firstAt[disk] != 45 {
		t.Fatalf("disk warning should first come at tick 45: %v", firstAt)
	}
	if firstAt[selfRule] != 110 || count[selfRule] != 1 {
		t.Fatalf("self alert should come once, at tick 110: first %v, count %v", firstAt, count)
	}
}
