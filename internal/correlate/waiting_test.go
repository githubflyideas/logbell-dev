package correlate

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func portAlert(host string, n int) rules.Alert {
	return rules.Alert{StoreID: int64(100 + n), Time: time.Now().UTC(), Rule: "Port down", Host: host, Key: fmt.Sprintf("%s|Gi0/%d", host, n),
		Level: "warning", Message: fmt.Sprintf("Gi0/%d down", n), Count: 1}
}

// The console shows what is being collected: which alerts, and when the message leaves.
func TestWaitingShowsWhatIsBeingCollected(t *testing.T) {
	var sent []rules.Digest
	agg := NewAggregator(AggregatorConfig{GroupWait: time.Minute, GroupInterval: 5 * time.Minute, PageSize: 10, MaxSamples: 3}, func(d rules.Digest) { sent = append(sent, d) })
	defer agg.Close()
	if w := agg.Waiting(); len(w) != 0 {
		t.Fatalf("nothing was submitted: %+v", w)
	}
	for i := 1; i <= 3; i++ {
		agg.Submit(portAlert("sw1", i))
	}
	agg.Submit(portAlert("sw2", 9))
	w := agg.Waiting()
	if len(w) != 2 || w[0].Alerts != 3 || w[1].Alerts != 1 || w[0].Ongoing {
		t.Fatalf("one entry for each device, the next to be sent first: %+v", w)
	}
	if !slices.Equal(w[0].Rows, []int64{101, 102, 103}) {
		t.Errorf("the alerts can be looked up: %v", w[0].Rows)
	}
	if left := time.Until(w[0].SendAt); left < 50*time.Second || left > time.Minute {
		t.Errorf("sent in %v, want a minute", left)
	}
	agg.Flush()
	if len(sent) != 2 || len(agg.Waiting()) != 0 {
		t.Errorf("sent %d, still waiting %+v", len(sent), agg.Waiting())
	}
}

// Whatever follows a message is collected for the longer interval, and is marked as an ongoing storm.
func TestWaitingInAStorm(t *testing.T) {
	sent := make(chan rules.Digest, 1)
	agg := NewAggregator(AggregatorConfig{GroupWait: 20 * time.Millisecond, GroupInterval: 5 * time.Minute, PageSize: 10, MaxSamples: 3}, func(d rules.Digest) { sent <- d })
	defer func() { agg.Close(); <-sent }()
	agg.Submit(portAlert("sw1", 1))
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the first digest was not sent")
	}
	agg.Submit(portAlert("sw1", 4))
	if w := agg.Waiting(); len(w) != 1 || !w[0].Ongoing || time.Until(w[0].SendAt) < 4*time.Minute {
		t.Errorf("an ongoing storm: %+v", w)
	}
}

// A digest sent after a crash still knows its alerts, also when the pending rows were written by a version without the column.
func TestAlertNumbersSurviveACrash(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "digest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE digest_pending(id INTEGER PRIMARY KEY AUTOINCREMENT, group_key TEXT NOT NULL, alert_json TEXT NOT NULL, created_ms INTEGER NOT NULL);
		INSERT INTO digest_pending(group_key, alert_json, created_ms) VALUES('sw1' || char(0) || 'rule:port down', '{"rule":"Port down","host":"sw1","key":"sw1|Gi0/1","level":"warning","message":"Gi0/1 down"}', 1)`); err != nil {
		t.Fatal(err)
	}
	cfg := AggregatorConfig{GroupWait: time.Hour, GroupInterval: time.Hour, PageSize: 10, MaxSamples: 3}
	before, err := NewDurableAggregator(cfg, db, func(rules.Digest) { t.Error("nothing is due before the crash") })
	if err != nil {
		t.Fatal(err)
	}
	before.Submit(portAlert("sw2", 2))
	before.Submit(portAlert("sw2", 3))

	var sent []rules.Digest
	after, err := NewDurableAggregator(cfg, db, func(d rules.Digest) { sent = append(sent, d) })
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	if n := after.RecoverPending(); n != 2 || len(sent) != 2 {
		t.Fatalf("recovered %d, sent %d, want 2", n, len(sent))
	}
	for _, d := range sent {
		switch d.Parts[0].Host {
		case "sw1":
			if d.Alerts != 1 || len(d.Rows) != 0 {
				t.Errorf("an alert from before the update has no number: %+v", d)
			}
		case "sw2":
			if d.Alerts != 2 || !slices.Equal(d.Rows, []int64{102, 103}) {
				t.Errorf("alerts %d rows %v, want 2 and [102 103]", d.Alerts, d.Rows)
			}
		}
	}
}
