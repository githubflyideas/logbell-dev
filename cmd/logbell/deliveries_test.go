package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

// post is a set of channels that write down what they get; those in broken refuse it.
type post struct {
	mu      sync.Mutex
	got     map[string][]string
	broken  map[string]bool
	srv     *httptest.Server
	targets []notify.Target
}

func newPost(t *testing.T, names ...string) *post {
	p := &post{got: map[string][]string{}, broken: map[string]bool{}}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/")
		if p.broken[name] {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		p.got[name] = append(p.got[name], string(b))
	}))
	t.Cleanup(p.srv.Close)
	for _, n := range names {
		p.targets = append(p.targets, notify.Target{Enabled: true, Name: n, Type: "webhook", URL: p.srv.URL + "/" + n})
	}
	return p
}

func (p *post) count(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.got[name])
}

func (p *post) set(name string, broken bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken[name] = broken
}

// outbox wires the digest, the channels and the delivery log together as run does.
func outbox(t *testing.T, st *store.Store, p *post, wait time.Duration) (*deliveries, *correlate.Aggregator) {
	t.Helper()
	out := notify.New()
	d := &deliveries{st: st, out: out, targets: func() []notify.Target { return p.targets }}
	out.Record, out.Journal = st.AddAlert, d
	agg, err := correlate.NewDurableAggregator(correlate.AggregatorConfig{GroupWait: wait}, st.DB(), func(dg rules.Digest) { out.Deliver(p.targets, dg) })
	if err != nil {
		t.Fatal(err)
	}
	return d, agg
}

func ports(host string, n int) []rules.Alert {
	var as []rules.Alert
	for i := range n {
		as = append(as, rules.Alert{Time: time.Now(), Rule: "Port down", Host: host, Key: fmt.Sprintf("%s Gi0/%d", host, i+1), Count: 2, Level: "err", Severity: "critical",
			Message: fmt.Sprintf("Interface Gi0/%d, changed state to down", i+1)})
	}
	return as
}

func pushes(t *testing.T, st *store.Store, q store.PushQuery) []store.Push {
	t.Helper()
	ps, err := st.QueryPushes(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func states(p store.Push) (s []string) {
	for _, c := range p.Channels {
		s = append(s, c.Name+" "+c.State)
	}
	return s
}

// Sixty ports of a switch go down at once. Every channel gets one list in two messages; the delivery log says which channel
// has it, names all sixty alerts, and sends it again to the one that did not get it once its address is corrected.
func TestDeliveryLogFromAlertToChannels(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := newPost(t, "ops", "boss", "night")
	p.set("boss", true)
	d, agg := outbox(t, st, p, time.Hour)
	for _, a := range ports("sw1", 60) {
		if st, _ := emitAlert(st, p.targets, agg, a); st != "queued" {
			t.Fatalf("status %q", st)
		}
	}
	w := agg.Waiting()
	if len(w) != 1 || w[0].Alerts != 60 || w[0].Hits != 120 || len(w[0].Rows) != 60 || len(w[0].Targets) != 60 || w[0].Ongoing || time.Until(w[0].SendAt) < 59*time.Minute {
		t.Fatalf("what is being collected: %+v", w)
	}
	if len(pushes(t, st, store.PushQuery{})) != 0 {
		t.Fatal("nothing was sent yet")
	}
	agg.Flush()
	d.out.Wait()
	if agg.Waiting() != nil {
		t.Fatal("nothing is being collected any more")
	}

	ps := pushes(t, st, store.PushQuery{Rule: "Port down"})
	if len(ps) != 1 || ps[0].Alerts != 60 || ps[0].Hits != 120 || ps[0].TargetCount != 60 || ps[0].Messages != 2 || ps[0].Host != "sw1" {
		t.Fatalf("delivery log: %+v", ps)
	}
	if got := states(ps[0]); !slices.Equal(got, []string{"ops ok", "boss failed", "night ok"}) {
		t.Fatalf("channels: %v", got)
	}
	if c := ps[0].Channels[1]; c.Parts != 0 || c.Tries != 1 || c.Error != "HTTP 403" {
		t.Errorf("the channel that refused: %+v", c)
	}
	in, err := st.QueryAlerts(context.Background(), store.AlertQuery{Push: ps[0].ID, Text: "gi0/60"})
	if err != nil || len(in) != 1 || in[0].Key != "sw1 Gi0/60" {
		t.Errorf("the last alert in the list: %+v %v", in, err)
	}
	// the other two channels hear about it, which is a notification of its own
	about := pushes(t, st, store.PushQuery{Rule: "Notification channel failure"})
	if len(about) != 1 || !slices.Equal(states(about[0]), []string{"ops ok", "night ok"}) || about[0].Alerts != 1 {
		t.Fatalf("notice about the channel: %+v", about)
	}
	if in, err := st.QueryAlerts(context.Background(), store.AlertQuery{Push: about[0].ID}); err != nil || len(in) != 1 {
		t.Errorf("alert of the notice: %+v %v", in, err)
	}

	if err := d.Resend(ps[0].ID, 0); !errors.Is(err, store.ErrPushBusy) {
		t.Errorf("ops has it already: %v", err)
	}
	if err := d.Resend(999, 0); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("no such notification: %v", err)
	}
	// boss moves to another address: the same channel by name
	p.set("boss", false)
	p.targets[1].URL = p.srv.URL + "/boss?token=new"
	if err := d.Resend(ps[0].ID, 1); err != nil {
		t.Fatal(err)
	}
	d.out.Wait()
	if c := pushes(t, st, store.PushQuery{ID: ps[0].ID})[0].Channels[1]; c.State != "ok" || c.Parts != 2 || c.Tries != 3 || c.Error != "" {
		t.Errorf("sent again: %+v", c)
	}
	if p.count("boss") != 2 || p.count("ops") != 3 {
		t.Errorf("only boss gets the two messages again: boss %d, ops %d", p.count("boss"), p.count("ops"))
	}
}

func TestResendToAChannelThatIsGone(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := newPost(t, "ops")
	p.set("ops", true)
	d, agg := outbox(t, st, p, 0)
	agg.Submit(ports("sw1", 1)[0])
	d.out.Wait()
	p.targets = nil
	id := pushes(t, st, store.PushQuery{})[0].ID
	for range 2 {
		if err := d.Resend(id, 0); !errors.Is(err, errNoChannel) {
			t.Fatalf("the channel was deleted: %v", err)
		}
	}
	if c := pushes(t, st, store.PushQuery{ID: id})[0].Channels[0]; c.State != "failed" || c.Error != "HTTP 403" {
		t.Errorf("it keeps its state: %+v", c)
	}
}

// Logbell is killed while it delivers. The next start finishes what is recent, marks what is old, and knows which channel was down.
func TestResumeAfterACrash(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := newPost(t, "ops", "boss")
	d, _ := outbox(t, st, p, 0)
	now := time.Now()
	open := func(at time.Time, host string) int64 {
		dg := rules.Digest{Parts: ports(host, 3)}
		id, err := st.AddPush(dg, []store.PushChannel{{N: 0, Key: notify.Key(p.targets[0]), Name: "ops", Type: "webhook"}, {N: 1, Key: notify.Key(p.targets[1]), Name: "boss", Type: "webhook"}}, at)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	old, recent := open(now.Add(-48*time.Hour), "sw1"), open(now.Add(-time.Hour), "sw2")
	d.report(recent, 0, notify.Outcome{State: notify.Sending, Parts: 1, Tries: 1}) // it had the first of three
	d.report(recent, 1, notify.Outcome{State: notify.Failed, Tries: 4, Error: "timeout"})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	if st, err = store.Open(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d, _ = outbox(t, st, p, 0)
	d.Resume(now)
	d.out.Wait()
	if got := states(pushes(t, st, store.PushQuery{ID: old})[0]); !slices.Equal(got, []string{"ops stopped", "boss stopped"}) {
		t.Errorf("two days old: %v", got)
	}
	r := pushes(t, st, store.PushQuery{ID: recent})[0]
	if got := states(r); !slices.Equal(got, []string{"ops ok", "boss failed"}) || r.Channels[0].Parts != 3 || r.Channels[0].Tries != 3 {
		t.Errorf("one hour old: %v %+v", got, r.Channels[0])
	}
	if p.count("ops") != 2 || p.count("boss") != 0 {
		t.Errorf("ops lacked two messages, boss had been given up: %d %d", p.count("ops"), p.count("boss"))
	}
	if d.out.Down(p.targets) != 1 {
		t.Errorf("boss was down before and nothing has worked since: %+v", d.out.Statuses())
	}
}

// The delivery log cannot be written: the alert goes out all the same.
func TestAlertsGoOutWithoutTheDeliveryLog(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := newPost(t, "ops")
	d, agg := outbox(t, st, p, 0)
	if _, err := st.DB().Exec(`DROP TABLE pushes`); err != nil {
		t.Fatal(err)
	}
	agg.Submit(ports("sw1", 1)[0])
	d.out.Wait()
	if p.count("ops") != 1 {
		t.Fatal("the alert did not go out")
	}
	d.Resume(time.Now()) // must not fall over either
}
