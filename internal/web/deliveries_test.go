package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

type pushList struct {
	Items        []store.Push    `json:"items"`
	Names        store.PushNames `json:"names"`
	WaitingCount int             `json:"waiting_count"`
	Waiting      []waitingPush   `json:"waiting"`
}

func TestDeliveryLogAPI(t *testing.T) {
	e := newEnv(t)
	c := e.userClient(auth.Admin)
	if err := e.cfg.SetNotify([]notify.Target{{Enabled: true, Name: "ops", Type: "dingtalk", URL: "https://oapi.dingtalk.com/robot/send?access_token=SECRETTOKEN"}, {Name: "off", Type: "webhook", URL: "https://x.example"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	digest := func(host string, n int) rules.Digest {
		d := rules.Digest{Group: host + "\x00rule:port down", Alerts: n, Hits: n}
		for i := range n {
			a := rules.Alert{Time: now, Rule: "Port down", Host: host, Key: fmt.Sprintf("%s Gi0/%d", host, i), Severity: "critical", Message: fmt.Sprintf("Interface Gi0/%d down", i)}
			d.Rows = append(d.Rows, e.st.AddAlert(a))
			d.Targets = append(d.Targets, fmt.Sprintf("Gi0/%d", i))
			if i == 0 {
				a.Text = "Aggregated alerts"
				d.Parts = []rules.Alert{a}
			}
		}
		return d
	}
	id, err := e.st.AddPush(digest("sw1", 20), []store.PushChannel{{N: 0, Key: "k", Name: "ops", Type: "dingtalk"}, {N: 1, Key: "k2", Name: "boss", Type: "smtp"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPushChannel(id, store.PushChannel{N: 1, State: "failed", Tries: 4, Error: "timeout"}, now); err != nil {
		t.Fatal(err)
	}
	waits := []correlate.Waiting{{Digest: digest("sw2", 3), Since: now.Add(-5 * time.Second), SendAt: now.Add(10 * time.Second)}, {Digest: digest("sw3", 1), SendAt: now.Add(-time.Second), Ongoing: true}}
	e.s.Waiting = func() []correlate.Waiting { return waits }

	list := func(q string) (l pushList) {
		t.Helper()
		c.getJSON("/api/v1/notify/log?"+q, &l)
		return l
	}
	l := list("names=1")
	if len(l.Items) != 1 || l.Items[0].ID != id || l.Items[0].Alerts != 20 || len(l.Items[0].Targets) != 12 || l.Items[0].TargetCount != 20 || len(l.Items[0].Channels) != 2 || l.Items[0].Channels[1].Error != "timeout" {
		t.Fatalf("list: %+v", l.Items)
	}
	if len(l.Names.Hosts) != 1 || len(l.Names.Channels) != 2 || l.WaitingCount != 2 || len(l.Waiting) != 2 {
		t.Fatalf("first page: %+v", l)
	}
	if l := list(""); l.Names.Hosts != nil {
		t.Errorf("names only when asked for: %+v", l.Names)
	}
	w := l.Waiting[0]
	if w.Host != "sw2" || w.Alerts != 3 || w.Ongoing || w.SendIn < 5000 || w.SendIn > 10000 || len(w.Channels) != 1 || w.Channels[0].Name != "ops" || w.Channels[0].State != "waiting" || w.ID != 0 {
		t.Errorf("being collected: %+v", w)
	}
	if l.Waiting[1].SendIn != 0 || !l.Waiting[1].Ongoing {
		t.Errorf("due already: %+v", l.Waiting[1])
	}
	for q, want := range map[string][2]int{ // sent, being collected
		"q=gi0/19": {1, 0}, "q=gi0/2": {1, 1}, "q=interface+sw3": {0, 1}, "host=sw2": {0, 1}, "rule=Port+down": {1, 2}, "rule=BGP": {0, 0}, "channel=ops": {1, 2}, "channel=boss": {1, 0},
		"state=failed": {1, 0}, "state=sending": {1, 2}, "state=ok": {0, 0}, "to=2020-01-01": {0, 0}, "from=2020-01-01": {1, 2}, "before=1": {0, 0},
	} {
		if l := list(q); len(l.Items) != want[0] || len(l.Waiting) != want[1] {
			t.Errorf("%s: %d sent and %d being collected, want %v", q, len(l.Items), len(l.Waiting), want)
		}
	}
	for _, q := range []string{"from=yesterday", "state=lost"} {
		if code, _ := c.do("GET", "/api/v1/notify/log?"+q, ""); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}

	var one struct {
		store.Push
		Texts []string `json:"texts"`
	}
	c.getJSON(fmt.Sprintf("/api/v1/notify/log/%d", id), &one)
	if len(one.Targets) != 20 || len(one.Texts) != 1 || !strings.Contains(one.Texts[0], "[Logbell alert] Port down") || !strings.Contains(one.Texts[0], "Aggregated alerts") {
		t.Errorf("one notification: %+v", one)
	}
	if code, _ := c.do("GET", "/api/v1/notify/log/999", ""); code != 404 {
		t.Errorf("unknown notification: %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/notify/log/x", ""); code != 400 {
		t.Errorf("not a number: %d", code)
	}

	alerts := func(q string) (rows []store.AlertRow) {
		t.Helper()
		c.getJSON("/api/v1/notify/log/alerts?"+q, &rows)
		return rows
	}
	if a := alerts(fmt.Sprintf("push=%d&limit=15", id)); len(a) != 15 || a[0].Key != "sw1 Gi0/19" {
		t.Errorf("alerts, first page: %d", len(a))
	} else if a = alerts(fmt.Sprintf("push=%d&before=%d", id, a[14].ID)); len(a) != 5 {
		t.Errorf("alerts, second page: %d", len(a))
	}
	if a := alerts("waiting=" + url.QueryEscape(w.Group) + "&q=gi0/1"); len(a) != 1 || a[0].Key != "sw2 Gi0/1" {
		t.Errorf("alerts being collected: %+v", a)
	}
	if a := alerts("waiting=gone"); len(a) != 0 {
		t.Errorf("sent in the meantime: %+v", a)
	}
	if code, _ := c.do("GET", "/api/v1/notify/log/alerts", ""); code != 400 {
		t.Errorf("which notification? %d", code)
	}

	if code, _ := c.do("POST", "/api/v1/notify/resend", `{"id":1,"channel":1}`); code != 404 {
		t.Errorf("a server without channels: %d", code)
	}
	var asked []int64
	e.s.Resend = func(id int64, n int) error {
		asked = append(asked, id, int64(n))
		switch id {
		case 7:
			return store.ErrPushBusy
		case 8:
			return errors.New("this channel no longer exists")
		}
		return e.st.SetPushChannel(id, store.PushChannel{N: n, State: "sending"}, now)
	}
	if code, m := c.do("POST", "/api/v1/notify/resend", fmt.Sprintf(`{"id":%d,"channel":1}`, id)); code != 200 || fmt.Sprint(asked) != fmt.Sprintf("[%d 1]", id) || !strings.Contains(fmt.Sprint(m["channels"]), "state:sending") {
		t.Errorf("send again: %d %v %v", code, asked, m)
	}
	for _, bad := range []string{`{"id":7,"channel":0}`, `{"id":8,"channel":0}`, `nonsense`} {
		if code, _ := c.do("POST", "/api/v1/notify/resend", bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	found := false
	for _, r := range e.aud.Recent(20) {
		found = found || r.Action == "send notification again" && r.Result == "ok" && strings.Contains(r.Detail, fmt.Sprintf(`"id":%d`, id))
	}
	if !found {
		t.Error("sending again belongs in the audit log")
	}
	if b, _ := json.Marshal(l); strings.Contains(string(b), "SECRETTOKEN") {
		t.Error("the delivery log must not give away the token of a channel")
	}
}

func TestHealthCountsOnlyChannelsInUse(t *testing.T) {
	e := newEnv(t)
	a := notify.Target{Enabled: true, Name: "gone-" + t.Name(), Type: "webhook", URL: "https://gone.example/" + t.Name()}
	if err := e.cfg.SetNotify([]notify.Target{a}); err != nil {
		t.Fatal(err)
	}
	notify.Default.Restore([]notify.Status{{Key: notify.Key(a), Name: a.Name, Down: true}})
	state := func() string {
		for _, c := range e.s.Health().Checks {
			if c.Name == "notify_channels" {
				return c.Detail
			}
		}
		return ""
	}
	if got := state(); got != "1 down" {
		t.Fatalf("health: %q", got)
	}
	if err := e.cfg.SetNotify(nil); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != "0 down" {
		t.Fatalf("a channel that was deleted is not a problem any more: %q", got)
	}
}
