package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Retry holds the intervals between retries after a failure (1 + len(Retry) attempts in all). Bots such as DingTalk occasionally rate-limit or time out, and a short-interval retry usually succeeds.
var Retry = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

// maxRetryWait caps a service-requested wait; anything longer waits this long instead, so one alert does not hold a goroutine too long.
const maxRetryWait = 2 * time.Minute

// scrubbed strips addresses and secrets from an error while keeping the permanent-failure / rate-limit judgement.
func scrubbed(err error, t Target) error {
	if err == nil {
		return nil
	}
	secrets := []string{t.Secret, t.URL}
	for k, v := range t.Params {
		if IsSecretParam(t.Type, k) {
			secrets = append(secrets, v)
		}
	}
	msg := scrub(err.Error(), secrets...)
	var f *failure
	if errors.As(err, &f) {
		return &failure{msg: msg, permanent: f.permanent, retryAfter: f.retryAfter}
	}
	return errors.New(msg)
}

// Status is one notification channel's delivery state, shown on the page.
type Status struct {
	Key       string    `json:"key"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Sent      int64     `json:"sent"`   // messages delivered successfully
	Failed    int64     `json:"failed"` // messages still failing after all retries
	LastOK    time.Time `json:"last_ok,omitempty"`
	LastFail  time.Time `json:"last_fail,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	Down      bool      `json:"down"` // the latest message still failed after all retries and has not recovered yet
}

// Notifier handles reliable delivery: retrying failures and recording each channel's state; when a channel fails or recovers it alerts through the other channels.
type Notifier struct {
	mu     sync.Mutex
	status map[string]*Status
	sleep  func(time.Duration)
	send   func(Target, string, rules.Alert) error
	// inflight counts running deliveries; idle (on mu) is broadcast when it
	// drops to zero. A WaitGroup would not do: alerts keep arriving while
	// Wait runs (shutdown, tests), and WaitGroup forbids Add concurrent
	// with Wait once the count can reach zero.
	inflight int
	idle     *sync.Cond
	// Record stores system-generated alerts (channel failure / recovery) so they also appear in the console alert list,
	// and returns the number each got there.
	Record func(rules.Alert) int64
	// Journal keeps what is sent and how every channel took it; nil keeps nothing.
	Journal Journal
}

// The states of one channel's delivery of one notification.
const (
	Sending   = "sending"
	Retrying  = "retrying" // an attempt failed, the next one follows
	Delivered = "ok"
	Failed    = "failed" // given up after all attempts
)

// Outcome is how far one channel got with one notification.
type Outcome struct {
	State string
	Parts int    // messages delivered so far
	Tries int    // attempts made, for all messages together
	Error string // of the latest failed attempt, without secrets; empty once everything is delivered
}

// Journal records notifications. Open is told what goes to which channels and returns where to report how each of them,
// by its place in ts, gets on. Reports for different channels arrive at the same time.
type Journal interface {
	Open(d rules.Digest, ts []Target) (report func(i int, o Outcome))
}

// Default is the process-wide deliverer.
var Default = New()

// New returns a deliverer that knows no channel yet.
func New() *Notifier { return &Notifier{status: map[string]*Status{}, sleep: time.Sleep, send: send} }

// key identifies a channel; it digests the address so the status API does not expose tokens.
func key(t Target) string {
	var ps []string
	for k, v := range t.Params {
		ps = append(ps, k+"="+v)
	}
	sort.Strings(ps)
	h := sha256.Sum256([]byte(t.Type + "\x00" + t.URL + "\x00" + t.Server + "\x00" + t.From + "\x00" + strings.Join(ps, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Send delivers one alert asynchronously to all enabled channels.
func Send(targets []Target, a rules.Alert) { Default.Send(targets, a) }

// Send delivers one alert asynchronously to all enabled channels, each retrying independently.
func (n *Notifier) Send(targets []Target, a rules.Alert) { n.Deliver(targets, rules.Single(a)) }

// Deliver sends a notification asynchronously to all enabled channels, each retrying independently.
func (n *Notifier) Deliver(targets []Target, d rules.Digest) {
	var on []Target
	for _, t := range targets {
		if t.Enabled {
			on = append(on, t)
		}
	}
	if len(d.Parts) == 0 {
		return
	}
	report := func(int, Outcome) {}
	if n.Journal != nil {
		report = n.Journal.Open(d, on)
	}
	for i, t := range on {
		n.Start(t, d.Parts, 0, targets, func(o Outcome) { report(i, o) })
	}
}

// Start sends the messages from number from on to one channel, in the background; all are the channels that
// hear about it when this one fails or works again.
func (n *Notifier) Start(t Target, parts []rules.Alert, from int, all []Target, report func(Outcome)) {
	n.mu.Lock()
	n.inflight++
	n.mu.Unlock()
	go func() {
		defer n.finished()
		n.deliver(t, parts, from, all, report)
	}()
}

func (n *Notifier) finished() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.inflight--; n.inflight == 0 && n.idle != nil {
		n.idle.Broadcast()
	}
}

// Wait waits until no delivery is running (used before exit and in tests).
// Sends may continue meanwhile; Wait returns at the first moment none is in
// flight, including retries and channel-state alerts they trigger.
func (n *Notifier) Wait() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.idle == nil {
		n.idle = sync.NewCond(&n.mu)
	}
	for n.inflight > 0 {
		n.idle.Wait()
	}
}

// deliver sends the messages in order and stops at the first one that cannot be delivered: the rest of a list
// is of no use without its beginning, and Start can take it up again from there.
func (n *Notifier) deliver(t Target, parts []rules.Alert, from int, all []Target, report func(Outcome)) {
	o := Outcome{State: Sending, Parts: from}
	var err error
	for o.Parts < len(parts) {
		if err = n.attempts(t, parts[o.Parts], &o, report); err != nil {
			break
		}
		if o.Parts++; o.Parts < len(parts) {
			o.State, o.Error = Sending, ""
			report(o)
		}
	}
	if o.State, o.Error = Delivered, ""; err != nil {
		o.State, o.Error = Failed, err.Error()
	}
	report(o)
	n.settle(t, parts[min(o.Parts, len(parts)-1)].Rule, o.Parts-from, err, all)
}

// attempts tries to deliver one message until it works or trying again is pointless.
func (n *Notifier) attempts(t Target, a rules.Alert, o *Outcome, report func(Outcome)) error {
	text := Text(a)
	for i := 0; ; i++ {
		o.Tries++
		err := scrubbed(n.send(t, text, a), t)
		if err == nil {
			return nil
		}
		if isPermanent(err) {
			log.Printf("Notification %s (%s) failed and retrying cannot succeed; giving up: %v", t.Name, t.Type, err)
			return err
		}
		if i >= len(Retry) {
			return err
		}
		wait := Retry[i]
		if w := min(retryWait(err), maxRetryWait); w > wait {
			wait = w // the service asked for a longer wait (rate limit); wait as it says
		}
		log.Printf("Notification %s (%s) attempt %d failed; retrying in %s: %v", t.Name, t.Type, i+1, wait, err)
		o.State, o.Error = Retrying, err.Error()
		report(*o)
		n.sleep(wait)
	}
}

// settle updates the channel's state after a notification about rule, and tells the other channels when the state changed.
func (n *Notifier) settle(t Target, rule string, sent int, err error, all []Target) {
	now := time.Now()
	n.mu.Lock()
	st := n.status[key(t)]
	if st == nil {
		st = &Status{Key: key(t)}
		n.status[key(t)] = st
	}
	st.Name, st.Type = t.Name, t.Type
	wasDown := st.Down
	st.Sent += int64(sent)
	if err == nil {
		st.LastOK, st.Down = now, false
	} else {
		st.Failed++
		st.LastFail, st.LastError, st.Down = now, err.Error(), true
	}
	n.mu.Unlock()

	if rule == ruleChannel { // a channel-state alert must not itself trigger channel-state alerts, avoiding a loop
		if err != nil {
			log.Printf("Notification %s: cannot send the channel status alert: %v", t.Name, err)
		}
		return
	}
	switch {
	case err != nil && !wasDown:
		log.Printf("Notification channel %s (%s) is failing: %v", t.Name, t.Type, err)
		how := fmt.Sprintf("failed %d times in a row", len(Retry)+1)
		if isPermanent(err) {
			how = "refuses messages"
		}
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "critical", Level: "crit",
			Source: "system", Count: 1, Text: fmt.Sprintf("Notification channel \"%s\" (%s) %s; alerts raised meanwhile may not have been delivered: %v\nUndelivered alert: %s",
				t.Name, TypeName(t.Type), how, err, rule)})
	case err == nil && wasDown:
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "info", Level: "info",
			Source: "system", Count: 1, Recovered: true, Text: fmt.Sprintf("Notification channel \"%s\" (%s) has recovered", t.Name, TypeName(t.Type))})
	}
}

func (n *Notifier) system(targets []Target, a rules.Alert) {
	if n.Record != nil {
		a.StoreID = n.Record(a)
	}
	if len(targets) > 0 {
		n.Send(targets, a)
	}
}

const ruleChannel = "Notification channel failure"

// TypeName returns a channel type's display name; unknown types are returned as-is.
func TypeName(id string) string {
	if n, ok := typeName[id]; ok {
		return n
	}
	if ct := channelTypes[id]; ct != nil {
		return ct.Name
	}
	return id
}

var typeName = map[string]string{"dingtalk": "DingTalk", "feishu": "Feishu", "wecom": "WeCom", "webhook": "Webhook", "mail": "Email (local)", "smtp": "Email (SMTP)"}

func others(all []Target, t Target) []Target {
	var out []Target
	for _, x := range all {
		if x.Enabled && key(x) != key(t) {
			out = append(out, x)
		}
	}
	return out
}

// Statuses returns each channel's state.
func (n *Notifier) Statuses() []Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Status, 0, len(n.status))
	for _, s := range n.status {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Restore takes over what is known about channels from before this start.
func (n *Notifier) Restore(old []Status) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range old {
		if n.status[s.Key] == nil {
			n.status[s.Key] = &s
		}
	}
}

// Down returns how many of these channels are switched on and failing (used by the health check).
func (n *Notifier) Down(targets []Target) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, t := range targets {
		if s := n.status[key(t)]; t.Enabled && s != nil && s.Down {
			c++
		}
	}
	return c
}

// Key returns a channel's state identifier, so the page can match configuration to state.
func Key(t Target) string { return key(t) }
