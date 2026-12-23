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
	// Record stores system-generated alerts (channel failure / recovery) so they also appear in the console alert list.
	Record func(rules.Alert)
}

// Default is the process-wide deliverer.
var Default = &Notifier{status: map[string]*Status{}, sleep: time.Sleep, send: send}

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

// Send delivers asynchronously to all enabled channels.
func Send(targets []Target, a rules.Alert) { Default.Send(targets, a) }

// Send delivers asynchronously to all enabled channels, each retrying independently.
func (n *Notifier) Send(targets []Target, a rules.Alert) {
	text := Text(a)
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		n.mu.Lock()
		n.inflight++
		n.mu.Unlock()
		go func(t Target) {
			defer n.finished()
			n.deliver(t, text, a, targets)
		}(t)
	}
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

func (n *Notifier) deliver(t Target, text string, a rules.Alert, all []Target) {
	var err error
	for i := 0; ; i++ {
		if err = n.send(t, text, a); err == nil {
			break
		}
		err = scrubbed(err, t)
		if isPermanent(err) {
			log.Printf("Notification %s (%s) failed and retrying cannot succeed; giving up: %v", t.Name, t.Type, err)
			break
		}
		if i >= len(Retry) {
			break
		}
		wait := Retry[i]
		if w := min(retryWait(err), maxRetryWait); w > wait {
			wait = w // the service asked for a longer wait (rate limit); wait as it says
		}
		log.Printf("Notification %s (%s) attempt %d failed; retrying in %s: %v", t.Name, t.Type, i+1, wait, err)
		n.sleep(wait)
	}
	now := time.Now()
	n.mu.Lock()
	st := n.status[key(t)]
	if st == nil {
		st = &Status{Key: key(t)}
		n.status[key(t)] = st
	}
	st.Name, st.Type = t.Name, t.Type
	wasDown := st.Down
	if err == nil {
		st.Sent++
		st.LastOK, st.Down = now, false
	} else {
		st.Failed++
		st.LastFail, st.LastError, st.Down = now, err.Error(), true
	}
	n.mu.Unlock()

	if a.Rule == ruleChannel { // a channel-state alert must not itself trigger channel-state alerts, avoiding a loop
		if err != nil {
			log.Printf("Notification %s: cannot send the channel status alert: %v", t.Name, err)
		}
		return
	}
	switch {
	case err != nil && !wasDown:
		log.Printf("Notification channel %s (%s) is failing: %v", t.Name, t.Type, err)
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "critical", Level: "crit",
			Source: "system", Count: 1, Text: fmt.Sprintf("Notification channel \"%s\" (%s) failed %d times in a row; alerts raised meanwhile may not have been delivered: %v\nUndelivered alert: %s",
				t.Name, TypeName(t.Type), len(Retry)+1, err, a.Rule)})
	case err == nil && wasDown:
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "info", Level: "info",
			Source: "system", Count: 1, Recovered: true, Text: fmt.Sprintf("Notification channel \"%s\" (%s) has recovered", t.Name, TypeName(t.Type))})
	}
}

func (n *Notifier) system(targets []Target, a rules.Alert) {
	if n.Record != nil {
		n.Record(a)
	}
	n.Send(targets, a)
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

// Down returns how many channels are currently failing (used by the health check).
func (n *Notifier) Down() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, s := range n.status {
		if s.Down {
			c++
		}
	}
	return c
}

// Key returns a channel's state identifier, so the page can match configuration to state.
func Key(t Target) string { return key(t) }
