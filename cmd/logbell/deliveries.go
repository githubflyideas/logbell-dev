package main

import (
	"errors"
	"log"
	"time"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

// resumeWithin is how old a notification may be for a new start to go on delivering it.
const resumeWithin = 24 * time.Hour

var errNoChannel = errors.New("this channel no longer exists; add it again under the same name to send the message there")

// deliveries keeps the delivery log: what went to which channels, and how each of them took it.
type deliveries struct {
	st      *store.Store
	out     *notify.Notifier
	targets func() []notify.Target
}

// Open writes down a notification that is about to go out. It goes out as well when that fails.
func (d *deliveries) Open(dg rules.Digest, ts []notify.Target) func(int, notify.Outcome) {
	chans := make([]store.PushChannel, 0, len(ts))
	for i, t := range ts {
		chans = append(chans, store.PushChannel{N: i, Key: notify.Key(t), Name: t.Name, Type: t.Type})
	}
	id, err := d.st.AddPush(dg, chans, time.Now())
	if err != nil {
		log.Printf("Cannot write the delivery log: %v", err)
		return func(int, notify.Outcome) {}
	}
	return func(i int, o notify.Outcome) { d.report(id, i, o) }
}

func (d *deliveries) report(id int64, n int, o notify.Outcome) {
	if err := d.st.SetPushChannel(id, store.PushChannel{N: n, State: o.State, Parts: o.Parts, Tries: o.Tries, Error: o.Error}, time.Now()); err != nil {
		log.Printf("Cannot write the delivery log: %v", err)
	}
}

// Resend sends a notification again to one of its channels that did not get it, from the first message it lacks.
func (d *deliveries) Resend(id int64, n int) error {
	parts, c, err := d.st.ReopenPush(id, n, time.Now())
	if err != nil {
		return err
	}
	all := d.targets()
	t := channelOf(c, all)
	if t == nil {
		d.report(id, n, notify.Outcome{State: notify.Failed, Parts: c.Parts, Tries: c.Tries, Error: c.Error})
		return errNoChannel
	}
	d.out.Start(*t, parts, min(c.Parts, len(parts)), all, func(o notify.Outcome) {
		o.Tries += c.Tries
		d.report(id, n, o)
	})
	return nil
}

// channelOf finds the channel a notification went to among the present ones: the very same, or the one that has its
// name now, such as after its token was corrected.
func channelOf(c store.PushChannel, ts []notify.Target) *notify.Target {
	var named *notify.Target
	for i, t := range ts {
		if notify.Key(t) == c.Key {
			return &ts[i]
		}
		if named == nil && t.Name == c.Name && t.Type == c.Type {
			named = &ts[i]
		}
	}
	return named
}

// Resume goes on where an earlier run of Logbell was cut off: it delivers what is still recent, and knows the channels' state.
func (d *deliveries) Resume(now time.Time) {
	recs, err := d.st.ChannelRecords()
	if err != nil {
		log.Printf("Cannot read the delivery log: %v", err)
	}
	inUse := map[string]bool{}
	for _, t := range d.targets() {
		inUse[notify.Key(t)] = true
	}
	var old []notify.Status
	for _, r := range recs {
		if !inUse[r.Key] {
			continue
		}
		old = append(old, notify.Status{Key: r.Key, Name: r.Name, Type: r.Type, Sent: r.Sent, Failed: r.Failed,
			LastOK: r.LastOK, LastFail: r.LastFail, LastError: r.LastError, Down: r.LastFail.After(r.LastOK)})
	}
	d.out.Restore(old)
	left, err := d.st.StopPushes(now.Add(-resumeWithin))
	if err != nil {
		log.Printf("Cannot read the delivery log: %v", err)
	}
	n := 0
	for _, p := range left {
		if err := d.Resend(p.ID, p.N); err == nil {
			n++
		}
	}
	if n > 0 {
		log.Printf("Delivering %d notifications that the last run could not finish", n)
	}
}
