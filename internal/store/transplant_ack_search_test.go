package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// Regression tests for the transplanted permanent ack variants and the log
// search fallbacks (multi-token AND, matched-rule search, literal FTS
// operators, short tokens).

// A permanent ack drops any until (even a past one, which would be an error
// for a timed silence) and holds firings arbitrarily far in the future.
func TestAckPermanentDropsUntilAndHoldsForever(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0))
	ack, err := s.AckAlertAt("link-down", "sw1", "ops", "known bad port",
		t0.Add(-time.Minute), t0.Add(time.Minute), true, time.Time{})
	if err != nil {
		t.Fatalf("permanent ack must ignore a stale until, not error: %v", err)
	}
	if !ack.Permanent || ack.Until != nil {
		t.Fatalf("permanent ack must carry no expiry: %+v", ack)
	}
	for _, at := range []time.Duration{time.Hour, 24 * time.Hour, 365 * 24 * time.Hour} {
		a := alertAt("link-down", "sw1", "sw1", t0.Add(at))
		if s.PrepareAlert(&a) || !a.AckPermanent || a.AckedBy != "ops" {
			t.Fatalf("firing at +%v must stay held by the permanent ack: %+v", at, a)
		}
	}
	// Other keys and other rules are unaffected.
	other := alertAt("link-down", "sw2", "sw2", t0.Add(time.Hour))
	if !s.PrepareAlert(&other) || other.AckPermanent {
		t.Fatalf("another key must notify: %+v", other)
	}
	otherRule := alertAt("bgp-down", "sw1", "sw1", t0.Add(time.Hour))
	if !s.PrepareAlert(&otherRule) || otherRule.AckPermanent {
		t.Fatalf("another rule must notify: %+v", otherRule)
	}
}

// Upgrading a plain ack of an older card to permanent keeps the earlier
// since, so cards already marked acknowledged stay marked and everything
// from the older card on is covered.
func TestAckPermanentUpgradeKeepsEarlierSince(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0))
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0.Add(5*time.Minute)))
	// Plain ack pinned to the older card.
	if _, err := s.AckAlertAt("link-down", "sw1", "ops", "", time.Time{},
		t0.Add(6*time.Minute), false, t0); err != nil {
		t.Fatal(err)
	}
	got := s.Alerts()
	if len(got) != 2 || got[0].AckedBy != "" || got[1].AckedBy != "ops" {
		t.Fatalf("plain ack must mark only the acked card: %+v", got)
	}
	// Upgrade to permanent without a since override: coverage widens back to
	// the older card instead of jumping to the newest firing.
	ack, err := s.AckAlertAt("link-down", "sw1", "ops", "", time.Time{},
		t0.Add(10*time.Minute), true, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if ack.Since.UnixMilli() != t0.UnixMilli() { // stored at millisecond precision
		t.Fatalf("permanent upgrade must keep the earlier since %v, got %v", t0, ack.Since)
	}
	got = s.Alerts()
	if len(got) != 2 || !got[0].AckPermanent || !got[1].AckPermanent {
		t.Fatalf("both cards must show permanent after upgrade: %+v", got)
	}
}

// Downgrading a permanent ack back to a plain ack re-enables notification
// for later firings and stops the permanent overlay.
func TestAckPermanentDowngradeToPlain(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0))
	if _, err := s.AckAlertAt("link-down", "sw1", "ops", "", time.Time{},
		t0.Add(time.Minute), true, time.Time{}); err != nil {
		t.Fatal(err)
	}
	held := alertAt("link-down", "sw1", "sw1", t0.Add(2*time.Minute))
	if s.PrepareAlert(&held) {
		t.Fatal("permanent ack must hold before downgrade")
	}
	ack, err := s.AckAlert("link-down", "sw1", "ops", "watching again", time.Time{}, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ack.Permanent || ack.Until != nil {
		t.Fatalf("plain re-ack must clear permanent: %+v", ack)
	}
	next := alertAt("link-down", "sw1", "sw1", t0.Add(4*time.Minute))
	if !s.PrepareAlert(&next) || next.AckedBy != "" || next.AckPermanent {
		t.Fatalf("later firing must notify after downgrade: %+v", next)
	}
	if acks := s.Acks(t0.Add(5 * time.Minute)); len(acks) != 1 || acks[0].Permanent {
		t.Fatalf("ack list must show the downgrade: %+v", acks)
	}
}

// Shadow and no-notify records never take a handling marker, even under a
// permanent ack, and they do not clear it either.
func TestAckPermanentLeavesShadowAndInfoAlone(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0))
	if _, err := s.AckAlertAt("link-down", "sw1", "ops", "", time.Time{},
		t0.Add(time.Minute), true, time.Time{}); err != nil {
		t.Fatal(err)
	}
	shadow := alertAt("link-down", "sw1", "sw1", t0.Add(2*time.Minute))
	shadow.Shadow = true
	if s.PrepareAlert(&shadow) || shadow.AckedBy != "" || shadow.AckPermanent {
		t.Fatalf("shadow record must stay unmarked: %+v", shadow)
	}
	info := alertAt("link-down", "sw1", "sw1", t0.Add(3*time.Minute))
	info.NoNotify = true
	info.Recovered = true
	if s.PrepareAlert(&info) || info.AckedBy != "" || info.AckPermanent {
		t.Fatalf("info record must stay unmarked: %+v", info)
	}
	if acks := s.Acks(t0.Add(4 * time.Minute)); len(acks) != 1 || !acks[0].Permanent {
		t.Fatalf("permanent ack must survive shadow/info records: %+v", acks)
	}
}

// sinceOverride only ever moves coverage earlier: a later override is
// ignored, and acking an event with no stored alert starts coverage at now.
func TestAckSinceOverrideOnlyEarlier(t *testing.T) {
	s := open(t, 0)
	t0 := time.Now().Add(-time.Hour)
	s.AddAlert(alertAt("link-down", "sw1", "sw1", t0))
	ack, err := s.AckAlertAt("link-down", "sw1", "ops", "", time.Time{},
		t0.Add(10*time.Minute), true, t0.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ack.Since.UnixMilli() != t0.UnixMilli() { // stored at millisecond precision
		t.Fatalf("a later sinceOverride must not move since forward: got %v want %v", ack.Since, t0)
	}
	now := t0.Add(time.Hour)
	ack, err = s.AckAlertAt("never-fired", "sw9", "ops", "", time.Time{}, now, true, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if ack.Since.UnixMilli() != now.UnixMilli() {
		t.Fatalf("acking an unseen event must start at now: got %v want %v", ack.Since, now)
	}
	later := alertAt("never-fired", "sw9", "sw9", now.Add(time.Minute))
	if s.PrepareAlert(&later) || !later.AckPermanent {
		t.Fatalf("first firing after a permanent ack must be held: %+v", later)
	}
}

// Permanent acks go through the same validation and trimming as plain acks.
func TestAckPermanentValidation(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	if _, err := s.AckAlertAt("  ", "sw1", "ops", "", time.Time{}, now, true, time.Time{}); err == nil {
		t.Fatal("permanent ack without a rule must error")
	}
	if _, err := s.AckAlertAt("r", "", "ops", "", time.Time{}, now, true, time.Time{}); err == nil {
		t.Fatal("permanent ack without a key must error")
	}
	if _, err := s.AckAlertAt("r", "k", "ops", strings.Repeat("x", 501), time.Time{}, now, true, time.Time{}); err == nil {
		t.Fatal("permanent ack with an over-long comment must error")
	}
	ack, err := s.AckAlertAt(" r ", " k ", "ops", "  note  ", time.Time{}, now, true, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if ack.Rule != "r" || ack.Key != "k" || ack.Comment != "note" {
		t.Fatalf("permanent ack fields must be trimmed: %+v", ack)
	}
}

// Literal FTS operators are taken as written: "alpha OR beta" must not be
// reinterpreted by the fallbacks into matching either word alone.
func TestQueryLogsLiteralFTSOperatorsNotReinterpreted(t *testing.T) {
	s := open(t, 7)
	t0 := time.Now()
	s.Add(logAt("sw1", "10.0.0.1", "alpha happened on the uplink", 6, t0))
	s.Add(logAt("sw1", "10.0.0.1", "beta happened on the uplink", 6, t0.Add(time.Second)))
	for _, q := range []string{"alpha OR beta", "alpha AND beta", "alpha NOT beta"} {
		res, err := s.QueryLogs(context.Background(), LogQuery{Text: q, MaxSev: -1, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(res) != 0 {
			t.Fatalf("literal operator query %q must not be reinterpreted, got %d rows", q, len(res))
		}
	}
	// Lowercase "or" is an ordinary token for the multi-token fallback.
	s.Add(logAt("sw2", "10.0.0.2", "beta before alpha on the downlink", 6, t0.Add(3*time.Second)))
	res, err := s.QueryLogs(context.Background(), LogQuery{Text: "alpha or beta", MaxSev: -1, Limit: 10})
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Raw, "before") {
		t.Fatalf("lowercase or must work as a fallback token: %v %+v", err, res)
	}
	// The literal phrase itself is still findable when it really appears.
	s.Add(logAt("sw1", "10.0.0.1", "alpha OR beta happened on the uplink", 6, t0.Add(2*time.Second)))
	res, err = s.QueryLogs(context.Background(), LogQuery{Text: "alpha OR beta", MaxSev: -1, Limit: 10})
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Raw, "alpha OR beta") {
		t.Fatalf("literal phrase must match literally: %v %+v", err, res)
	}
}

func TestHasLiteralFTSOpTable(t *testing.T) {
	cases := []struct {
		toks []string
		want bool
	}{
		{[]string{"alpha", "OR", "beta"}, true},
		{[]string{"alpha", "AND", "beta"}, true},
		{[]string{"NOT", "alpha"}, true},
		{[]string{"alpha", "or", "beta"}, false},
		{[]string{"alpha", "beta"}, false},
		{[]string{"ORANGE", "ANDREW"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := hasLiteralFTSOp(c.toks); got != c.want {
			t.Errorf("hasLiteralFTSOp(%v) = %v, want %v", c.toks, got, c.want)
		}
	}
}

// Short tokens (under the trigram minimum) join the fallback as LIKE terms:
// mixed with an indexed token, all-short, and with LIKE wildcards escaped.
func TestQueryLogsShortTokenFallbacks(t *testing.T) {
	s := open(t, 7)
	t0 := time.Now()
	s.Add(logAt("sw1", "10.0.0.1", "%BGP-5-ADJCHANGE: neighbor 10.1.1.1 state up", 5, t0))
	s.Add(logAt("sw1", "10.0.0.1", "%BGP-3-NOTIFICATION: neighbor 10.1.1.2 state down", 3, t0.Add(time.Second)))
	s.Add(logAt("sw2", "10.0.0.2", "link up port x9 ready", 6, t0.Add(2*time.Second)))
	s.Add(logAt("sw2", "10.0.0.2", "link up only", 6, t0.Add(3*time.Second)))
	s.Add(logAt("sw3", "10.0.0.3", "zz marker xa_b present", 6, t0.Add(4*time.Second)))
	s.Add(logAt("sw3", "10.0.0.3", "zz marker xaxb present", 6, t0.Add(5*time.Second)))
	cases := []struct {
		query string
		want  string // substring the single hit must contain
	}{
		{"bgp up", "state up"}, // indexed token + short token, not adjacent
		{"up x9", "port x9"},   // all tokens short: row-by-row LIKE
		{"zz a_", "xa_b"},      // underscore is literal, not a wildcard
		{"bgp zz", ""},         // no line has both: no hit
		{"up", "state up"},     // single short token still searches
	}
	for _, c := range cases {
		res, err := s.QueryLogs(context.Background(), LogQuery{Text: c.query, MaxSev: -1, Limit: 10})
		if err != nil {
			t.Fatalf("query %q: %v", c.query, err)
		}
		if c.want == "" {
			if len(res) != 0 {
				t.Fatalf("query %q must find nothing, got %+v", c.query, res)
			}
			continue
		}
		found := false
		for _, r := range res {
			if strings.Contains(r.Raw, c.want) {
				found = true
			}
			if c.query == "zz a_" && strings.Contains(r.Raw, "xaxb") {
				t.Fatalf("query %q must not treat _ as a wildcard: %+v", c.query, res)
			}
			if c.query == "bgp up" && strings.Contains(r.Raw, "state down") {
				t.Fatalf("query %q must require the short token too: %+v", c.query, res)
			}
		}
		if !found {
			t.Fatalf("query %q must find %q, got %+v", c.query, c.want, res)
		}
	}
}

// The matched-rule fallback respects the other filters, needs every token,
// and only scans the last 24 hours unless a start time is given.
func TestQueryLogsMatchesFallbackFiltersAndWindow(t *testing.T) {
	s := open(t, 7)
	t0 := time.Now()
	mk := func(host string, sev int, at time.Time, rule string) syslog.Message {
		m := logAt(host, "10.0.0.1", "ordinary looking line", sev, at)
		m.Matches = []syslog.RuleMatch{{Index: 4, Rule: rule, Keywords: []string{"ordinary"}, PushStatus: "pushed"}}
		return m
	}
	s.Add(mk("sw1", 3, t0, "uplink flap watch"))
	s.Add(mk("sw2", 6, t0.Add(time.Second), "uplink flap watch"))
	s.Add(mk("sw1", 3, t0.Add(-48*time.Hour), "uplink flap watch"))
	query := func(q LogQuery) []LogRow {
		t.Helper()
		res, err := s.QueryLogs(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// Both recent lines match by rule name; the 48-hour-old one is outside
	// the fallback's default window.
	if res := query(LogQuery{Text: "flap watch", MaxSev: -1, Limit: 10}); len(res) != 2 {
		t.Fatalf("rule-name fallback must find the 2 recent lines, got %d", len(res))
	}
	// An explicit start time widens the window to include the old line.
	if res := query(LogQuery{Text: "flap watch", MaxSev: -1, Limit: 10,
		From: t0.Add(-72 * time.Hour)}); len(res) != 3 {
		t.Fatalf("explicit From must include the old line, got %d", len(res))
	}
	// Host and severity filters still apply to the fallback.
	if res := query(LogQuery{Text: "flap watch", Host: "sw2", MaxSev: -1, Limit: 10}); len(res) != 1 || res[0].Host != "sw2" {
		t.Fatalf("host filter must apply to matches fallback: %+v", res)
	}
	if res := query(LogQuery{Text: "flap watch", MaxSev: 3, Limit: 10}); len(res) != 1 || res[0].Severity != 3 {
		t.Fatalf("severity filter must apply to matches fallback: %+v", res)
	}
	// Every token must appear in the recorded matches.
	if res := query(LogQuery{Text: "flap nonexistent", MaxSev: -1, Limit: 10}); len(res) != 0 {
		t.Fatalf("all fallback tokens must match, got %+v", res)
	}
	// The recorded match detail round-trips on fallback hits.
	res := query(LogQuery{Text: "uplink", MaxSev: -1, Limit: 10})
	if len(res) != 2 || len(res[0].Matches) != 1 || res[0].Matches[0].Index != 4 ||
		res[0].Matches[0].PushStatus != "pushed" {
		t.Fatalf("matches must round-trip on fallback hits: %+v", res)
	}
}
