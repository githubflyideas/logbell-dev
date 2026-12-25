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
)

// messages hands every message of a notification to f.
func messages(f func(rules.Alert)) func(rules.Digest) {
	return func(d rules.Digest) {
		for _, m := range d.Parts {
			f(m)
		}
	}
}

// digestLab collects what an aggregator sends.
type digestLab struct {
	t   *testing.T
	mu  sync.Mutex
	out []rules.Alert
	agg *Aggregator
}

func newDigestLab(t *testing.T, wait, interval time.Duration) *digestLab {
	l := &digestLab{t: t}
	l.agg = NewAggregator(AggregatorConfig{GroupWait: wait, GroupInterval: interval}, messages(func(a rules.Alert) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.out = append(l.out, a)
	}))
	t.Cleanup(l.agg.Close)
	return l
}

// next waits for the n-th notification.
func (l *digestLab) next(n int) rules.Alert {
	l.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		if len(l.out) >= n {
			defer l.mu.Unlock()
			return l.out[n-1]
		}
		l.mu.Unlock()
	}
	l.t.Fatalf("notification %d never came", n)
	return rules.Alert{}
}

func (l *digestLab) sent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.out)
}

var digestStart = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func port(n int, sec int, up bool) rules.Alert {
	a := rules.Alert{Time: digestStart.Add(time.Duration(sec) * time.Second), Rule: "Port down", Host: "sw1", Key: fmt.Sprintf("sw1 Gi1/0/%d", n),
		Level: "err", Severity: "warning", Count: 1, Message: fmt.Sprintf("Gi1/0/%d down", n)}
	if up {
		a.Recovered, a.Level, a.Severity, a.Message = true, "info", "info", fmt.Sprintf("Gi1/0/%d up", n)
	}
	return a
}

// 48 ports back after a power cut used to be 48 notifications.
func TestRecoveriesAreDigested(t *testing.T) {
	l := newDigestLab(t, 50*time.Millisecond, time.Hour)
	if l.agg.Submit(port(1, 0, true)) {
		t.Fatal("the first recovery is sent at once")
	}
	for i := 2; i <= 48; i++ {
		if !l.agg.Submit(port(i, i, true)) {
			t.Fatalf("recovery %d must be collected", i)
		}
	}
	if a := l.next(1); a.Text != "" || !a.Recovered || a.Key != "sw1 Gi1/0/1" {
		t.Fatalf("%+v", a)
	}
	a := l.next(2)
	if !a.Recovered || a.Severity != "info" || !strings.HasPrefix(a.Text, "47 recovered on sw1 over 46s\nAffected (47 total") ||
		!strings.HasSuffix(a.Text, "\n- Gi1/0/48") || strings.Contains(a.Text, "(recovered)") {
		t.Fatalf("%+v", a)
	}
	// The group stays open for the interval: a recovery now is sent at once again, without waiting for it.
	if l.agg.Submit(port(1, 60, true)) || l.next(3).Key != "sw1 Gi1/0/1" {
		t.Fatalf("a later recovery: %+v", l.next(3))
	}
	if s := l.agg.Stats(); s.Emitted+s.Collapsed != s.Received-int64(s.PendingBuckets) {
		t.Fatalf("%+v", s)
	}
}

// A port that keeps changing is one line of a digest, and the state told last is the true one.
func TestFlappingPortIsOneLine(t *testing.T) {
	l := newDigestLab(t, time.Hour, time.Hour)
	for i := range 20 {
		l.agg.Submit(port(1, i, i%2 == 1))
	}
	l.agg.Submit(port(2, 20, false))
	if n := l.sent(); n != 0 {
		t.Fatalf("%d sent early", n)
	}
	l.agg.Flush()
	a := l.next(1)
	if a.Recovered || a.Severity != "warning" || a.Key != "sw1 Gi1/0/2" || !strings.HasPrefix(a.Text, "Aggregated 11 alerts on sw1 over 20s\n") ||
		!strings.Contains(a.Text, "\n- Gi1/0/1 (x10, recovered)\n- Gi1/0/2\n") {
		t.Fatalf("%+v", a)
	}
	if l.sent() != 1 {
		t.Fatalf("%d notifications", l.sent())
	}
	for i := range 3 { // ends down
		l.agg.Submit(port(3, 30+i, i%2 == 1))
	}
	l.agg.Flush()
	if a := l.next(2); a.Recovered || !strings.Contains(a.Text, "\n- Gi1/0/3 (x2)") {
		t.Fatalf("%+v", a)
	}
	l.agg.Submit(port(4, 40, false)) // ends up: the whole digest is good news
	l.agg.Submit(port(4, 41, true))
	l.agg.Flush()
	if a := l.next(3); !a.Recovered || a.Severity != "info" || !strings.HasPrefix(a.Text, "Aggregated 1 alert, all recovered on sw1 over 1s\n") {
		t.Fatalf("%+v", a)
	}
}

// An incident on the device begins between a port's alert and its recovery: they are still told together.
func TestRecoveryFindsItsAlertInAnotherGroup(t *testing.T) {
	l := newDigestLab(t, time.Hour, time.Hour)
	l.agg.Submit(port(1, 0, false))
	up := port(1, 5, true)
	up.Merged = "sw1 board fault"
	if !l.agg.Submit(up) {
		t.Fatal("must wait with its alert, or it would overtake it")
	}
	l.agg.Flush()
	if a := l.next(1); !a.Recovered || l.sent() != 1 {
		t.Fatalf("%d sent, first %+v", l.sent(), a)
	}
}

// Silenced while waiting: somebody acknowledged with silence, or a maintenance window began.
func TestAlertsSilencedWhileWaitingAreNotSent(t *testing.T) {
	l := newDigestLab(t, time.Hour, time.Hour)
	l.agg.Hold = func(a *rules.Alert) bool { return a.Key == "sw1 Gi1/0/1" }
	l.agg.Submit(port(1, 0, false))
	l.agg.Submit(port(1, 1, false))
	l.agg.Submit(port(2, 2, false))
	l.agg.Flush()
	if a := l.next(1); a.Key != "sw1 Gi1/0/2" || a.Text != "" || l.sent() != 1 {
		t.Fatalf("%d sent, first %+v", l.sent(), a)
	}
	l.agg.Submit(port(1, 3, false))
	l.agg.Flush()
	if s := l.agg.Stats(); l.sent() != 1 || s.Held != 3 || s.Emitted != 1 || s.Collapsed != 0 || s.PendingBuckets != 0 {
		t.Fatalf("%d sent, %+v", l.sent(), s)
	}
}

// Rules without a port or neighbour in their group give every alert the same key. The digest then has to quote the logs:
// "5 alerts on r1" does not say which neighbours are gone.
func TestDigestQuotesLogsWhenTargetsSayNothing(t *testing.T) {
	l := newDigestLab(t, time.Hour, time.Hour)
	for i := 1; i <= 7; i++ {
		l.agg.Submit(rules.Alert{Time: digestStart, Rule: "BGP neighbor down", Host: "r1", Key: "r1", Severity: "critical", Level: "err", Count: i, Message: fmt.Sprintf("neighbor 10.0.0.%d Down", i)})
	}
	l.agg.Flush()
	a := l.next(1)
	if !strings.HasPrefix(a.Text, "Aggregated 7 alerts, 28 hits on r1\nLog: neighbor 10.0.0.1 Down\n") || !strings.Contains(a.Text, "Log: neighbor 10.0.0.5 Down\n(7 different logs in all") ||
		strings.Contains(a.Text, "Affected") || len(a.Samples) != 7 {
		t.Fatalf("%q", a.Text)
	}
	mixed := port(1, 0, false)
	mixed.Merged = "sw1 restart"
	other := mixed
	other.Rule, other.Key, other.Severity, other.Level, other.Message = "OSPF neighbor down", "sw1", "critical", "alert", "nbr down"
	l.agg.Submit(mixed)
	l.agg.Submit(other)
	l.agg.Flush()
	if a := l.next(2); a.Severity != "critical" || !strings.Contains(a.Text, "\n- Port down: Gi1/0/1\n- OSPF neighbor down: sw1\n") {
		t.Fatalf("%+v", a)
	}
}

// Sending does not hold the lock, and still keeps the order.
func TestDigestsLeaveInOrder(t *testing.T) {
	block := make(chan struct{})
	var mu sync.Mutex
	var order []string
	agg := NewAggregator(AggregatorConfig{GroupWait: 10 * time.Millisecond, GroupInterval: time.Hour}, messages(func(a rules.Alert) {
		<-block
		mu.Lock()
		order = append(order, a.Message)
		mu.Unlock()
	}))
	agg.Submit(port(1, 0, false))
	for deadline := time.Now().Add(5 * time.Second); agg.Stats().Emitted == 0; time.Sleep(time.Millisecond) { // the digest is on its way out
		if time.Now().After(deadline) {
			t.Fatal("never sent")
		}
	}
	done := make(chan bool)
	go func() { done <- agg.Submit(port(1, 1, true)) }()
	select {
	case <-done: // the recovery is queued behind the alert, without waiting for a slow channel
	case <-time.After(5 * time.Second):
		t.Fatal("Submit waits for the sender")
	}
	close(block)
	agg.Close()
	if strings.Join(order, ", ") != "Gi1/0/1 down, Gi1/0/1 up" {
		t.Fatalf("%q", order)
	}
}

// Rows that cannot be read are reported, not deleted without a word.
func TestUnreadablePendingRowsAreReported(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got []rules.Alert
	agg, err := NewDurableAggregator(AggregatorConfig{GroupWait: time.Hour}, db, messages(func(a rules.Alert) { got = append(got, a) }))
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	agg.OnError = func(op string, err error) { problems = append(problems, err.Error()) }
	agg.Submit(port(1, 0, false))
	if _, err := db.Exec(`INSERT INTO digest_pending(group_key, alert_json, created_ms) VALUES('x', '{', 0)`); err != nil {
		t.Fatal(err)
	}
	again, err := NewDurableAggregator(AggregatorConfig{GroupWait: time.Hour}, db, messages(func(a rules.Alert) { got = append(got, a) }))
	if err != nil {
		t.Fatal(err)
	}
	again.OnError = agg.OnError
	if n := again.RecoverPending(); n != 1 || len(got) != 1 || got[0].Key != "sw1 Gi1/0/1" {
		t.Fatalf("%d recovered: %+v", n, got)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "row 2") {
		t.Fatalf("%q", problems)
	}
	if n := again.RecoverPending(); n != 0 {
		t.Fatalf("%d sent twice", n)
	}
}
