package notify

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// journal remembers what a Notifier reports, by channel name.
type journal struct {
	mu     sync.Mutex
	opened []rules.Digest
	seen   map[string][]Outcome // of the latest notification to a channel of that name
}

func (j *journal) Open(d rules.Digest, ts []Target) func(int, Outcome) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.opened = append(j.opened, d)
	if d.Parts[0].Rule == ruleChannel {
		return func(int, Outcome) {}
	}
	return func(i int, o Outcome) {
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.seen == nil {
			j.seen = map[string][]Outcome{}
		}
		j.seen[ts[i].Name] = append(j.seen[ts[i].Name], o)
	}
}

func (j *journal) last(name string) Outcome {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.seen[name]) == 0 {
		return Outcome{}
	}
	return j.seen[name][len(j.seen[name])-1]
}

// One notification of three messages goes to four channels, and every one of them ends in its own way.
func TestJournalHearsHowEachChannelGetsOn(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{}
	flaky := 2
	n := newNotifier(func(tg Target, text string, a rules.Alert) error {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case tg.Name == "refuses" && a.Text == "part 2":
			return &failure{msg: "token s3cret is invalid", permanent: true}
		case tg.Name == "flaky" && a.Text == "part 2" && flaky > 0:
			flaky--
			return errors.New("503")
		case tg.Name == "down" && a.Rule != ruleChannel:
			return errors.New("no route to host")
		}
		if a.Rule != ruleChannel {
			got[tg.Name] = append(got[tg.Name], a.Text)
		}
		return nil
	})
	j := &journal{}
	n.Journal = j
	n.Record = func(rules.Alert) int64 { return 77 }
	var parts []rules.Alert
	for i := range 3 {
		parts = append(parts, rules.Alert{Rule: "Port down", Text: fmt.Sprintf("part %d", i+1)})
	}
	n.Deliver([]Target{
		{Enabled: true, Name: "good", Type: "webhook", URL: "https://a"},
		{Name: "switched off", Type: "webhook", URL: "https://b"},
		{Enabled: true, Name: "refuses", Type: "dingtalk", URL: "https://c", Secret: "s3cret"},
		{Enabled: true, Name: "flaky", Type: "feishu", URL: "https://d"},
		{Enabled: true, Name: "down", Type: "wecom", URL: "https://e"},
	}, rules.Digest{Parts: parts, Alerts: 9})
	n.Wait()

	all := []string{"part 1", "part 2", "part 3"}
	if !slices.Equal(got["good"], all) || !slices.Equal(got["flaky"], all) || !slices.Equal(got["refuses"], all[:1]) || got["down"] != nil || got["switched off"] != nil {
		t.Fatalf("messages must arrive in order, and stop at the first that cannot be delivered: %v", got)
	}
	for name, want := range map[string]Outcome{
		"good":    {State: Delivered, Parts: 3, Tries: 3},
		"flaky":   {State: Delivered, Parts: 3, Tries: 5},
		"refuses": {State: Failed, Parts: 1, Tries: 2, Error: "token *** is invalid"},
		"down":    {State: Failed, Tries: 1 + len(Retry), Error: "no route to host"},
	} {
		if o := j.last(name); o != want {
			t.Errorf("%s: %+v, want %+v", name, o, want)
		}
	}
	if !slices.ContainsFunc(j.seen["flaky"], func(o Outcome) bool { return o.State == Retrying && o.Parts == 1 && o.Error == "503" }) {
		t.Errorf("an attempt that failed is reported while the next one waits: %+v", j.seen["flaky"])
	}
	if len(j.seen["switched off"]) != 0 {
		t.Error("a channel that is switched off gets nothing and has no outcome")
	}
	// the notices about the two failing channels are notifications too, with the alert they are about
	if len(j.opened) != 3 || !slices.Equal(j.opened[2].Rows, []int64{77}) || j.opened[2].Alerts != 1 {
		t.Errorf("notices about channels belong into the journal: %+v", j.opened)
	}
	for _, s := range n.Statuses() {
		if want := map[string][2]int64{"good": {3, 0}, "flaky": {3, 0}, "refuses": {1, 1}, "down": {0, 1}}[s.Name]; s.Sent < want[0] || s.Failed != want[1] {
			t.Errorf("status of %s: %+v", s.Name, s)
		}
	}
}

// Start takes a notification up again from the message the channel lacks.
func TestStartGoesOnFromTheMessageThatIsMissing(t *testing.T) {
	var got []string
	n := newNotifier(func(_ Target, _ string, a rules.Alert) error { got = append(got, a.Text); return nil })
	var o Outcome
	tg := Target{Name: "a", Type: "webhook", URL: "https://a"}
	n.Start(tg, []rules.Alert{{Text: "1"}, {Text: "2"}, {Text: "3"}}, 1, []Target{tg}, func(x Outcome) { o = x })
	n.Wait()
	if !slices.Equal(got, []string{"2", "3"}) || o != (Outcome{State: Delivered, Parts: 3, Tries: 2}) {
		t.Fatalf("sent %v, outcome %+v", got, o)
	}
	if s := n.Statuses(); len(s) != 1 || s[0].Sent != 2 {
		t.Fatalf("only what was sent now counts: %+v", s)
	}
	n.Deliver([]Target{{Enabled: true}}, rules.Digest{}) // nothing to say
	n.Wait()
	if len(got) != 2 {
		t.Fatal("an empty digest must not send anything")
	}
}

func TestRestoredStateOfChannels(t *testing.T) {
	fail := true
	n := newNotifier(func(tg Target, _ string, _ rules.Alert) error {
		if fail && tg.Name == "a" {
			return &failure{msg: "gone", permanent: true}
		}
		return nil
	})
	a, b := Target{Enabled: true, Name: "a", Type: "webhook", URL: "https://a"}, Target{Enabled: true, Name: "b", Type: "webhook", URL: "https://b"}
	at := time.Now().Add(-time.Hour)
	n.Restore([]Status{{Key: Key(a), Name: "a", Sent: 5, Failed: 2, LastFail: at, LastError: "gone", Down: true}, {Key: "deleted since", Down: true}})
	if d := n.Down([]Target{a, b}); d != 1 {
		t.Fatalf("%d channels down; only those in use count", d)
	}
	off := a
	off.Enabled = false
	if d := n.Down([]Target{off, b}); d != 0 {
		t.Fatalf("a channel that is switched off is not a problem, got %d", d)
	}
	var said []string
	n.Record = func(a rules.Alert) int64 { said = append(said, a.Text); return 0 }
	n.Send([]Target{a, b}, rules.Alert{Rule: "r"})
	n.Wait()
	if len(said) != 0 {
		t.Fatalf("it was down before the restart and still is, which is no news: %v", said)
	}
	fail = false
	n.Send([]Target{a, b}, rules.Alert{Rule: "r"})
	n.Wait()
	if len(said) != 1 || !strings.Contains(said[0], "has recovered") {
		t.Fatalf("its recovery must be reported: %v", said)
	}
	n.Restore([]Status{{Key: Key(a), Down: true}})
	if s := n.status[Key(a)]; s.Down || s.Sent != 6 || s.Failed != 3 {
		t.Fatalf("what is known now must not be overwritten: %+v", s)
	}
}

// A channel that says no at once was not tried four times, and the notice about it must not claim so.
func TestNoticeAboutARefusal(t *testing.T) {
	var said string
	n := newNotifier(func(tg Target, _ string, a rules.Alert) error {
		if tg.Name == "a" {
			return &failure{msg: "invalid token", permanent: true}
		}
		return nil
	})
	n.Record = func(a rules.Alert) int64 { said = a.Text; return 0 }
	n.Send([]Target{{Enabled: true, Name: "a", Type: "dingtalk", URL: "https://a"}}, rules.Alert{Rule: "Port down"})
	n.Wait()
	if !strings.Contains(said, `"a" (DingTalk) refuses messages`) || strings.Contains(said, "times in a row") {
		t.Fatalf("notice: %q", said)
	}
}
