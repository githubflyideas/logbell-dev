package correlate

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	_ "modernc.org/sqlite"
)

func waitAlert(t *testing.T, ch <-chan rules.Alert) rules.Alert {
	t.Helper()
	select {
	case al := <-ch:
		return al
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for emitted alert")
		return rules.Alert{}
	}
}

func TestAggregatorZeroTruncationAndAutoPagination(t *testing.T) {
	ch := make(chan rules.Alert, 8)
	agg := NewAggregator(AggregatorConfig{
		GroupWait:     10 * time.Second,
		GroupInterval: 60 * time.Second,
		PageSize:      50,
		MaxSamples:    10,
	}, messages(func(a rules.Alert) { ch <- a }))
	defer agg.Close()

	// Case 1: 24 ports -> 1 single message containing ALL 24 targets, zero truncation.
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 24; i++ {
		agg.Submit(rules.Alert{
			Time:    base.Add(time.Duration(i) * 200 * time.Millisecond),
			Rule:    "Port down",
			Host:    "sw-core-01",
			Key:     fmt.Sprintf("sw-core-01|GE1/0/%02d", i),
			Level:   "warning",
			Count:   1,
			Message: fmt.Sprintf("Interface GE1/0/%02d is down", i),
		})
	}
	agg.Flush()

	got := waitAlert(t, ch)
	if strings.Contains(got.Text, "more") {
		t.Fatalf("24-port digest must not truncate:\n%s", got.Text)
	}
	for i := 1; i <= 24; i++ {
		want := fmt.Sprintf("GE1/0/%02d", i)
		if !strings.Contains(got.Text, want) {
			t.Fatalf("missing target %s in digest:\n%s", want, got.Text)
		}
	}

	// Case 2: 120 ports -> 3 paginated messages [Part 1/3]..[Part 3/3], ALL 120 targets listed.
	for i := 1; i <= 120; i++ {
		agg.Submit(rules.Alert{
			Time:    base.Add(time.Duration(i) * 100 * time.Millisecond),
			Rule:    "Port down",
			Host:    "sw-chassis-02",
			Key:     fmt.Sprintf("sw-chassis-02|XG%03d", i),
			Level:   "critical",
			Count:   1,
			Message: fmt.Sprintf("XG%03d down", i),
		})
	}
	agg.Flush()

	p1 := waitAlert(t, ch)
	p2 := waitAlert(t, ch)
	p3 := waitAlert(t, ch)
	combined := p1.Text + "\n" + p2.Text + "\n" + p3.Text
	if !strings.Contains(p1.Text, "[Part 1/3]") || !strings.Contains(p2.Text, "[Part 2/3]") || !strings.Contains(p3.Text, "[Part 3/3]") {
		t.Fatalf("expected 3 paginated parts, got:\n%s", combined)
	}
	for i := 1; i <= 120; i++ {
		want := fmt.Sprintf("XG%03d", i)
		if !strings.Contains(combined, want) {
			t.Fatalf("missing target %s across paginated digest", want)
		}
	}
}

func TestAggregatorHotToggleDisableFlushesImmediately(t *testing.T) {
	ch := make(chan rules.Alert, 4)
	agg := NewAggregator(AggregatorConfig{
		GroupWait:     10 * time.Minute,
		GroupInterval: 10 * time.Minute,
	}, messages(func(a rules.Alert) { ch <- a }))
	defer agg.Close()

	// Buffer 1 alert while enabled.
	if !agg.Submit(rules.Alert{Time: time.Now(), Rule: "PSU failed", Host: "sw1", Key: "sw1|PSU1", Message: "PSU1 down"}) {
		t.Fatal("expected alert to be buffered when enabled")
	}
	// Turning digest OFF via SetConfig(GroupWait=0) must flush the pending alert immediately.
	agg.SetConfig(AggregatorConfig{GroupWait: 0, GroupInterval: 60 * time.Second})
	flushed := waitAlert(t, ch)
	if flushed.Rule != "PSU failed" {
		t.Fatalf("expected pending alert flushed on disable, got %+v", flushed)
	}
	// Subsequent alerts bypass buffering immediately.
	if agg.Submit(rules.Alert{Time: time.Now(), Rule: "Fan failed", Host: "sw1", Key: "sw1|FAN1", Message: "FAN1 down"}) {
		t.Fatal("expected immediate pass-through when disabled")
	}
	direct := waitAlert(t, ch)
	if direct.Rule != "Fan failed" {
		t.Fatalf("expected direct alert, got %+v", direct)
	}
}

// The recovery of something whose alert still waits goes out with it: one digest instead of an alert that is already out of date.
func TestAggregatorDigestsRecoveryWithItsAlertAndFlushesOnShutdown(t *testing.T) {
	ch := make(chan rules.Alert, 8)
	agg := NewAggregator(AggregatorConfig{
		GroupWait:     10 * time.Second,
		GroupInterval: 60 * time.Second,
	}, messages(func(a rules.Alert) { ch <- a }))

	now := time.Now()
	agg.Submit(rules.Alert{Time: now, Rule: "BGP down", Host: "rtr-01", Key: "rtr-01|10.0.0.2", Level: "critical", Message: "BGP down 1"})
	agg.Submit(rules.Alert{Time: now.Add(time.Second), Rule: "BGP down", Host: "rtr-01", Key: "rtr-01|10.0.0.3", Level: "critical", Message: "BGP down 2"})
	agg.Submit(rules.Alert{Time: now.Add(2 * time.Second), Rule: "BGP down", Host: "rtr-01", Key: "rtr-01|10.0.0.2", Level: "info", Message: "BGP up", Recovered: true})

	agg.Submit(rules.Alert{Time: now.Add(3 * time.Second), Rule: "Fan fail", Host: "rtr-02", Key: "rtr-02|FAN1", Level: "warning", Message: "Fan 1 fail"})
	agg.Close()

	first := waitAlert(t, ch)
	second := waitAlert(t, ch)
	if !strings.Contains(first.Text, "Aggregated 2 alerts") || !strings.Contains(first.Text, "\n- 10.0.0.2 (recovered)\n- 10.0.0.3\n") || first.Recovered {
		t.Fatalf("expected one digest that names what has recovered, got %+v", first)
	}
	if second.Rule != "Fan fail" {
		t.Fatalf("expected shutdown flush second, got %+v", second)
	}
	if len(ch) != 0 {
		t.Fatalf("nothing else was due: %+v", <-ch)
	}
}

func TestAggregatorCrashRecoveryFromSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "digest.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	agg1, err := NewDurableAggregator(AggregatorConfig{
		GroupWait:     10 * time.Minute,
		GroupInterval: 10 * time.Minute,
	}, db, messages(func(rules.Alert) {
		t.Error("agg1 should not emit before crash")
	}))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)
	for i := 1; i <= 12; i++ {
		agg1.Submit(rules.Alert{
			Time:    base.Add(time.Duration(i) * time.Second),
			Rule:    "Port down",
			Host:    "sw-crash-01",
			Key:     fmt.Sprintf("sw-crash-01|GE0/%d", i),
			Level:   "critical",
			Message: fmt.Sprintf("GE0/%d down", i),
		})
	}

	ch := make(chan rules.Alert, 4)
	agg2, err := NewDurableAggregator(DefaultAggregatorConfig(), db, messages(func(a rules.Alert) { ch <- a }))
	if err != nil {
		t.Fatal(err)
	}
	defer agg2.Close()

	n := agg2.RecoverPending()
	if n != 1 {
		t.Fatalf("expected 1 recovered digest, got %d", n)
	}
	got := waitAlert(t, ch)
	if !strings.Contains(got.Text, "Aggregated 12 alerts on sw-crash-01") {
		t.Fatalf("unexpected recovered digest:\n%s", got.Text)
	}
	if st := agg2.Stats(); st.Recovered != 12 || st.Collapsed != 11 {
		t.Fatalf("unexpected recovery stats: %+v", st)
	}
	var rem int
	_ = db.QueryRow(`SELECT COUNT(*) FROM digest_pending`).Scan(&rem)
	if rem != 0 {
		t.Fatalf("expected 0 remaining rows in digest_pending, got %d", rem)
	}
}

func TestAggregatorHighConcurrencyRace(t *testing.T) {
	var emitMu sync.Mutex
	emitted := 0
	agg := NewAggregator(AggregatorConfig{
		GroupWait:     5 * time.Millisecond,
		GroupInterval: 10 * time.Millisecond,
	}, messages(func(a rules.Alert) {
		emitMu.Lock()
		emitted++
		emitMu.Unlock()
	}))

	const workers = 20
	const perWorker = 25
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				agg.Submit(rules.Alert{
					Time:    time.Now(),
					Rule:    "Port down",
					Host:    fmt.Sprintf("sw-%d", id%4),
					Key:     fmt.Sprintf("sw-%d|GE0/%d", id%4, i),
					Level:   "warning",
					Message: "down",
				})
				if i%7 == 0 {
					_ = agg.Stats()
				}
			}
		}(w)
	}
	wg.Wait()
	agg.Close()

	st := agg.Stats()
	if st.Received != workers*perWorker {
		t.Fatalf("expected received=%d, got %d", workers*perWorker, st.Received)
	}
	if st.Emitted+st.Collapsed != st.Received {
		t.Fatalf("alert accounting mismatch: emitted(%d) + collapsed(%d) != received(%d)", st.Emitted, st.Collapsed, st.Received)
	}
}

func TestAggregatorEmitBeforeDeleteAndNewRowSurvives(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "order.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	var agg *Aggregator
	sawOldRowsDuringEmit := false
	submittedConcurrent := false

	agg, err = NewDurableAggregator(AggregatorConfig{
		GroupWait:     10 * time.Minute,
		GroupInterval: 10 * time.Minute,
	}, db, messages(func(al rules.Alert) {
		// During emit, the flushed rows MUST still exist in digest_pending (at-least-once safety).
		var cnt int
		_ = db.QueryRow(`SELECT COUNT(*) FROM digest_pending`).Scan(&cnt)
		if cnt == 2 {
			sawOldRowsDuringEmit = true
		}
		// Simulate a brand-new alert for the SAME group_key arriving concurrently during emit.
		if !submittedConcurrent {
			submittedConcurrent = true
			agg.Submit(rules.Alert{
				Time:    time.Now(),
				Rule:    "Port down",
				Host:    "sw-race-01",
				Key:     "sw-race-01|GE0/99",
				Level:   "critical",
				Message: "concurrent new port down",
			})
		}
	}))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	agg.Submit(rules.Alert{Time: now, Rule: "Port down", Host: "sw-race-01", Key: "sw-race-01|GE0/1", Level: "warning", Message: "GE0/1 down"})
	agg.Submit(rules.Alert{Time: now.Add(time.Second), Rule: "Port down", Host: "sw-race-01", Key: "sw-race-01|GE0/2", Level: "warning", Message: "GE0/2 down"})

	agg.Flush()

	if !sawOldRowsDuringEmit {
		t.Fatal("expected pending rows to remain in SQLite until after emit completes")
	}
	// The 2 flushed rows must be deleted, while the 1 concurrent new row MUST still survive!
	var remaining int
	_ = db.QueryRow(`SELECT COUNT(*) FROM digest_pending`).Scan(&remaining)
	if remaining != 1 {
		t.Fatalf("expected exactly 1 concurrent new row surviving in digest_pending, got %d", remaining)
	}
	agg.Close()
}

func TestAggregatorReportsPersistErrorsAndFailsOpen(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan rules.Alert, 2)
	agg, err := NewDurableAggregator(AggregatorConfig{
		GroupWait:     10 * time.Minute,
		GroupInterval: 10 * time.Minute,
	}, db, messages(func(a rules.Alert) { ch <- a }))
	if err != nil {
		t.Fatal(err)
	}
	defer agg.Close()

	var errOps []string
	var errMu sync.Mutex
	agg.OnError = func(op string, e error) {
		errMu.Lock()
		errOps = append(errOps, op)
		errMu.Unlock()
	}

	// Close the underlying DB to force SQLite write failures.
	_ = db.Close()
	buffered := agg.Submit(rules.Alert{Time: time.Now(), Rule: "Port down", Host: "sw1", Key: "sw1|GE0/1", Message: "down"})
	if buffered {
		t.Fatal("expected persist failure to fail open (buffered=false), not trap alert in RAM")
	}
	got := waitAlert(t, ch)
	if got.Rule != "Port down" {
		t.Fatalf("expected immediate fail-open emit, got %+v", got)
	}

	errMu.Lock()
	gotOps := append([]string(nil), errOps...)
	errMu.Unlock()
	st := agg.Stats()
	if len(gotOps) == 0 || st.PersistErrors == 0 || st.PendingBuckets != 0 {
		t.Fatalf("expected persist error reported with 0 pending buckets, got ops=%v stats=%+v", gotOps, st)
	}
}
