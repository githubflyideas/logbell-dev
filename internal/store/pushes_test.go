package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

var pushStart = time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)

// addPush stores n alerts of a rule on a device and the notification that carries them all.
func addPush(t *testing.T, st *Store, at time.Time, rule, host string, n int, chans ...string) int64 {
	t.Helper()
	d := rules.Digest{Group: host + "\x00rule:" + rule, Alerts: n, Hits: 2 * n}
	for i := range n {
		a := rules.Alert{Time: at.Add(time.Duration(i) * time.Second), Rule: rule, Host: host, Addr: "10.0.0.1", Key: fmt.Sprintf("%s Gi0/%d", host, i+1),
			Severity: "critical", Message: fmt.Sprintf("%%LINK-3-UPDOWN: Interface Gi0/%d, changed state to down", i+1), Samples: []string{fmt.Sprintf("sample <%s> of 100%% %d", host, i+1)}}
		d.Rows = append(d.Rows, st.AddAlert(a))
		d.Targets = append(d.Targets, fmt.Sprintf("Gi0/%d", i+1))
		if i == 0 {
			a.Text = fmt.Sprintf("Aggregated %d alerts on %s", n, host)
			d.Parts = []rules.Alert{a}
		}
	}
	var cs []PushChannel
	for i, c := range chans {
		cs = append(cs, PushChannel{N: i, Key: "key-" + c, Name: c, Type: "webhook"})
	}
	id, err := st.AddPush(d, cs, at.Add(15*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func setChannel(t *testing.T, st *Store, id int64, n int, state, msg string) {
	t.Helper()
	if err := st.SetPushChannel(id, PushChannel{N: n, State: state, Parts: map[string]int{"ok": 1}[state], Tries: 2, Error: msg}, pushStart.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func pushIDs(t *testing.T, st *Store, q PushQuery) []int64 {
	t.Helper()
	ps, err := st.QueryPushes(context.Background(), q)
	if err != nil {
		t.Fatalf("%+v: %v", q, err)
	}
	ids := []int64{}
	for _, p := range ps {
		ids = append(ids, p.ID)
	}
	return ids
}

func TestDeliveryLog(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	all := addPush(t, st, pushStart, "Port down", "sw1", 30, "DingTalk", "Mail")                          // both have it
	half := addPush(t, st, pushStart.Add(time.Minute), "BGP neighbor down", "sw2", 1, "DingTalk", "Mail") // Mail failed
	busy := addPush(t, st, pushStart.Add(2*time.Minute), "Port down", "sw2", 2, "Mail")
	none := addPush(t, st, pushStart.Add(3*time.Minute), "Port down", "sw3", 1) // nobody to send it to
	setChannel(t, st, all, 0, "ok", "")
	setChannel(t, st, all, 1, "ok", "")
	setChannel(t, st, half, 0, "ok", "")
	setChannel(t, st, half, 1, "failed", "connection refused")
	setChannel(t, st, busy, 0, "retrying", "timeout")

	for _, c := range []struct {
		q    PushQuery
		want []int64
	}{
		{PushQuery{}, []int64{none, busy, half, all}},
		{PushQuery{Limit: 2}, []int64{none, busy}},
		{PushQuery{Limit: 2, BeforeID: busy}, []int64{half, all}},
		{PushQuery{ID: half}, []int64{half}},
		{PushQuery{From: pushStart.Add(time.Minute), To: pushStart.Add(3 * time.Minute)}, []int64{busy, half}},
		{PushQuery{State: "ok"}, []int64{all}},
		{PushQuery{State: "failed"}, []int64{none, half}},
		{PushQuery{State: "sending"}, []int64{busy}},
		{PushQuery{Channel: "Mail"}, []int64{busy, half, all}},
		{PushQuery{Channel: "Mail", State: "failed"}, []int64{half}},
		{PushQuery{Channel: "DingTalk", State: "failed"}, []int64{}},
		{PushQuery{Channel: "DingTalk", State: "ok"}, []int64{half, all}}, // whatever the others say
		{PushQuery{Channel: "DingTalk", State: "sending"}, []int64{}},
		{PushQuery{Channel: "Pager"}, []int64{}},
		{PushQuery{Host: "sw2"}, []int64{busy, half}},
		{PushQuery{Host: "10.0.0.1"}, []int64{none, busy, half, all}},
		{PushQuery{Rule: "Port down", Host: "sw2"}, []int64{busy}},
		{PushQuery{Text: "gi0/17"}, []int64{all}},             // an alert folded far down in the list
		{PushQuery{Text: "UPDOWN gi0/2"}, []int64{busy, all}}, // words in any order, in the log line
		{PushQuery{Text: "sample sw3"}, []int64{none}},
		{PushQuery{Text: "100%"}, []int64{none, busy, half, all}},
		{PushQuery{Text: "_"}, []int64{}}, // not a wildcard, and field names such as ack_comment are not searched
		{PushQuery{Text: "severity"}, []int64{}},
		{PushQuery{Text: "bgp sw1"}, []int64{}},
	} {
		if got := pushIDs(t, st, c.q); !slices.Equal(got, c.want) {
			t.Errorf("%+v: got %v, want %v", c.q, got, c.want)
		}
	}

	ps, err := st.QueryPushes(ctx, PushQuery{ID: all})
	if err != nil || len(ps) != 1 {
		t.Fatal(ps, err)
	}
	p := ps[0]
	if p.Alerts != 30 || p.Hits != 60 || p.TargetCount != 30 || p.Targets[29] != "Gi0/30" || p.Messages != 1 || p.Rule != "Port down" || p.Host != "sw1" || p.Severity != "critical" ||
		p.Line != "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down" || !p.Time.Equal(pushStart.Add(15*time.Second)) || len(p.Channels) != 2 || p.Channels[1].Name != "Mail" || p.Channels[1].State != "ok" || p.Channels[1].Tries != 2 {
		t.Errorf("notification: %+v", p)
	}
	if p.Shorten(); len(p.Targets) != shownTargets || p.TargetCount != 30 {
		t.Errorf("shortened: %d of %d", len(p.Targets), p.TargetCount)
	}
	parts, err := st.PushParts(all)
	if err != nil || len(parts) != 1 || parts[0].Text != "Aggregated 30 alerts on sw1" {
		t.Errorf("messages: %+v %v", parts, err)
	}
	if _, err := st.PushParts(999); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("messages of an unknown notification: %v", err)
	}

	// the alerts in it, searchable down to the log lines
	alerts := func(q AlertQuery) (keys []string) {
		rows, err := st.QueryAlerts(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			keys = append(keys, r.Key)
		}
		return keys
	}
	if got := alerts(AlertQuery{Push: all}); len(got) != 30 || got[0] != "sw1 Gi0/30" {
		t.Errorf("alerts of the notification: %v", got)
	}
	if got := alerts(AlertQuery{Push: all, Text: "sample 17"}); !slices.Equal(got, []string{"sw1 Gi0/17"}) {
		t.Errorf("searched alerts: %v", got)
	}
	if got := alerts(AlertQuery{IDs: []int64{31, 1}}); !slices.Equal(got, []string{"sw2 Gi0/1", "sw1 Gi0/1"}) {
		t.Errorf("alerts by number: %v", got)
	}
	if got := alerts(AlertQuery{IDs: []int64{}}); got != nil {
		t.Errorf("no numbers, no alerts: %v", got)
	}

	names, err := st.PushNames(ctx)
	if err != nil || !slices.Equal(names.Hosts, []string{"sw1", "sw2", "sw3"}) || !slices.Equal(names.Rules, []string{"BGP neighbor down", "Port down"}) || !slices.Equal(names.Channels, []string{"DingTalk", "Mail"}) {
		t.Errorf("names: %+v %v", names, err)
	}

	recs, err := st.ChannelRecords()
	if err != nil || len(recs) != 2 {
		t.Fatal(recs, err)
	}
	if m := recs[1]; m.Key != "key-Mail" || m.Sent != 1 || m.Failed != 1 || m.LastError != "connection refused" || !m.LastFail.Equal(pushStart.Add(time.Hour)) || !m.LastOK.Equal(pushStart.Add(time.Hour)) {
		t.Errorf("record of Mail: %+v", m)
	}
	if d := recs[0]; d.Sent != 2 || d.Failed != 0 || !d.LastFail.IsZero() || d.LastError != "" {
		t.Errorf("record of DingTalk: %+v", d)
	}
}

func TestReopenPush(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := addPush(t, st, pushStart, "Port down", "sw1", 1, "a", "b")
	setChannel(t, st, id, 0, "ok", "")
	setChannel(t, st, id, 1, "failed", "no route")
	if _, _, err := st.ReopenPush(id, 0, pushStart); !errors.Is(err, ErrPushBusy) {
		t.Fatalf("a channel that has the message: %v", err)
	}
	if _, _, err := st.ReopenPush(id, 7, pushStart); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("a channel it never went to: %v", err)
	}
	parts, c, err := st.ReopenPush(id, 1, pushStart)
	if err != nil || len(parts) != 1 || c.Name != "b" || c.Key != "key-b" || c.Tries != 2 || c.Error != "no route" {
		t.Fatalf("%+v %+v %v", parts, c, err)
	}
	if _, _, err := st.ReopenPush(id, 1, pushStart); !errors.Is(err, ErrPushBusy) {
		t.Fatalf("two at a time must not both send it: %v", err)
	}
}

// A run that was cut off leaves deliveries nobody works on: they are marked, and the recent ones are named so that they can go on.
func TestStopPushes(t *testing.T) {
	st, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := addPush(t, st, pushStart, "Port down", "sw1", 1, "a")
	id := addPush(t, st, pushStart.Add(time.Hour), "Port down", "sw2", 1, "a", "b", "c")
	setChannel(t, st, id, 1, "ok", "")
	setChannel(t, st, id, 2, "retrying", "timeout")
	refs, err := st.StopPushes(pushStart.Add(time.Minute))
	if err != nil || !slices.Equal(refs, []PushRef{{id, 0}, {id, 2}}) {
		t.Fatalf("%v %v", refs, err)
	}
	if got := pushIDs(t, st, PushQuery{State: "failed"}); !slices.Equal(got, []int64{id, old}) {
		t.Fatalf("stopped deliveries show as not delivered: %v", got)
	}
	if refs, err = st.StopPushes(time.Time{}); err != nil || refs != nil {
		t.Fatalf("nothing is open any more: %v %v", refs, err)
	}
}

func TestDeliveryLogFollowsTheRetention(t *testing.T) {
	st, err := Open(t.TempDir(), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	addPush(t, st, pushStart, "Port down", "sw1", 3, "a")
	id := addPush(t, st, pushStart.AddDate(0, 0, 5), "Port down", "sw2", 1, "a")
	st.purge(pushStart.AddDate(0, 0, 8))
	if got := pushIDs(t, st, PushQuery{}); !slices.Equal(got, []int64{id}) {
		t.Fatalf("left after the clean-up: %v", got)
	}
	var n int
	if err := st.db.QueryRow(`SELECT count(*) FROM push_channels`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d channel rows left, %v", n, err)
	}
	if ok, detail := st.Health(); !ok {
		t.Fatal(detail)
	}
}

// The database of an older version has no push_id on its alerts; opening it adds the column and keeps the alerts.
func TestDeliveryLogInAnOlderDatabase(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	st.AddAlert(rules.Alert{Time: pushStart, Rule: "Port down", Key: "sw1"})
	for _, q := range []string{`DROP INDEX alerts_push`, `ALTER TABLE alerts DROP COLUMN push_id`, `DROP TABLE pushes`, `DROP TABLE push_channels`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := addPush(t, st, pushStart, "Port down", "sw2", 2, "a")
	if rows, err := st.QueryAlerts(context.Background(), AlertQuery{}); err != nil || len(rows) != 3 {
		t.Fatalf("%d alerts, %v", len(rows), err)
	}
	if rows, err := st.QueryAlerts(context.Background(), AlertQuery{Push: id}); err != nil || len(rows) != 2 {
		t.Fatalf("%d alerts in the notification, %v", len(rows), err)
	}
}
