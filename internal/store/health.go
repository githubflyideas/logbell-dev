package store

import (
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Rule health counts: aggregated by day (only 9 days kept, rows = rules x days, bounded);
// last_match/last_fire/enabled_since live in rule_state. Match counts aggregate in memory first and
// flush to disk periodically, avoiding a DB write per hit; alert volume is small and writes directly.

type RuleHealth struct {
	Rule         string     `json:"rule"`
	EnabledSince *time.Time `json:"enabled_since,omitempty"`
	LastMatch    *time.Time `json:"last_match,omitempty"`
	LastFire     *time.Time `json:"last_fire,omitempty"`
	Matches7d    int64      `json:"matches_7d"`
	Alerts7d     int64      `json:"alerts_7d"`
	Shadow7d     int64      `json:"shadow_7d"`
	Flags        []string   `json:"flags,omitempty"` // never_matched / frequent / shadow
}

const healthSchema = `
CREATE TABLE IF NOT EXISTS rule_state (
	rule          TEXT PRIMARY KEY,
	enabled       INTEGER NOT NULL DEFAULT 0,
	enabled_since INTEGER NOT NULL DEFAULT 0,
	last_match    INTEGER NOT NULL DEFAULT 0,
	last_fire     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rule_daily (
	rule    TEXT NOT NULL,
	day     TEXT NOT NULL,
	matches INTEGER NOT NULL DEFAULT 0,
	alerts  INTEGER NOT NULL DEFAULT 0,
	shadow  INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (rule, day)
) WITHOUT ROWID;
`

func dayKey(t time.Time) string { return t.Format("2006-01-02") }

// SyncRules records each rule's enable start: newly enabled (including shadow) records now, continuously enabled does not refresh, disabled/deleted clears.
func (s *Store) SyncRules(rs []rules.Rule, now time.Time) {
	seen := map[string]bool{}
	for _, r := range rs {
		seen[r.Name] = true
		if r.Enabled {
			s.execNote("record rule enabled", `INSERT INTO rule_state(rule,enabled,enabled_since) VALUES(?,1,?)
				ON CONFLICT(rule) DO UPDATE SET enabled_since=CASE WHEN enabled=0 THEN excluded.enabled_since ELSE enabled_since END, enabled=1`,
				r.Name, now.UnixMilli())
		} else {
			s.execNote("record rule disabled", `INSERT INTO rule_state(rule,enabled,enabled_since) VALUES(?,0,0)
				ON CONFLICT(rule) DO UPDATE SET enabled=0, enabled_since=0`, r.Name)
		}
	}
	rows, err := s.db.Query(`SELECT rule FROM rule_state WHERE enabled=1`)
	if err != nil {
		s.note("read rule state", err)
		return
	}
	defer rows.Close()
	var gone []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			s.note("read rule state", err)
			return
		}
		if !seen[name] {
			gone = append(gone, name)
		}
	}
	if err := rows.Err(); err != nil {
		s.note("read rule state", err)
		return
	}
	for _, name := range gone {
		s.execNote("clear state of deleted rules", `UPDATE rule_state SET enabled=0, enabled_since=0 WHERE rule=?`, name)
	}
}

// RecordMatch aggregates one rule hit (in memory); the writer flushes it via flushHealth periodically.
func (s *Store) RecordMatch(name string, t time.Time) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.pendingMatches == nil {
		s.pendingMatches = map[string]*pendingMatch{}
	}
	key := name + "\x00" + dayKey(t)
	p := s.pendingMatches[key]
	if p == nil {
		p = &pendingMatch{name: name}
		s.pendingMatches[key] = p
	}
	p.count++
	if t.After(p.last) {
		p.last = t
	}
}

type pendingMatch struct {
	name  string
	count int64
	last  time.Time
}

func (s *Store) maybeFlushHealth(now time.Time) {
	s.healthMu.Lock()
	due := len(s.pendingMatches) > 0 && now.Sub(s.lastHealthFlush) >= 5*time.Second
	s.healthMu.Unlock()
	if due {
		s.flushHealth()
	}
}

// flushHealth writes the pending match counts. flushMu is held across taking and writing them: without it
// the writer's timer could take the counts and still be writing while RuleHealthFor flushed an empty set
// and read the table, reporting a rule that just matched as "never matched".
func (s *Store) flushHealth() {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.healthMu.Lock()
	pending := s.pendingMatches
	s.pendingMatches = nil
	s.lastHealthFlush = time.Now()
	s.healthMu.Unlock()
	for _, p := range pending {
		name := p.name
		day := dayKey(p.last)
		s.execNote("write rule hit statistics", `INSERT INTO rule_daily(rule,day,matches) VALUES(?,?,?)
			ON CONFLICT(rule,day) DO UPDATE SET matches=matches+excluded.matches`, name, day, p.count)
		s.execNote("write rule last hit time", `INSERT INTO rule_state(rule,last_match) VALUES(?,?)
			ON CONFLICT(rule) DO UPDATE SET last_match=MAX(last_match, excluded.last_match)`,
			name, p.last.UnixMilli())
	}
	// keep only 9 days; the count table is bounded
	s.execNote("prune expired rule statistics", `DELETE FROM rule_daily WHERE day < ?`, dayKey(time.Now().AddDate(0, 0, -9)))
}

// recordAlertHealth is called from AddAlert: alert volume is small, write directly.
func (s *Store) recordAlertHealth(a rules.Alert) {
	col := "alerts"
	if a.Shadow {
		col = "shadow"
	}
	s.execNote("write rule alert statistics", `INSERT INTO rule_daily(rule,day,`+col+`) VALUES(?,?,1)
		ON CONFLICT(rule,day) DO UPDATE SET `+col+`=`+col+`+1`, a.Rule, dayKey(a.Time))
	s.execNote("write rule last alert time", `INSERT INTO rule_state(rule,last_fire) VALUES(?,?)
		ON CONFLICT(rule) DO UPDATE SET last_fire=MAX(last_fire, excluded.last_fire)`,
		a.Rule, a.Time.UnixMilli())
}

// RuleHealthFor returns health and status markers for the current rule set.
// never_matched: enabled over 1 hour and still never hit; frequent: >=100 alerts in 7 days;
// shadow: shadow mode with shadow alerts accumulated in the last 7 days.
func (s *Store) RuleHealthFor(rs []rules.Rule, now time.Time) []RuleHealth {
	s.flushHealth()
	since := dayKey(now.AddDate(0, 0, -6))
	out := make([]RuleHealth, 0, len(rs))
	for _, r := range rs {
		h := RuleHealth{Rule: r.Name}
		var enabledSince, lastMatch, lastFire int64
		s.scanNote("read rule state", s.db.QueryRow(`SELECT enabled_since,last_match,last_fire FROM rule_state WHERE rule=?`, r.Name),
			&enabledSince, &lastMatch, &lastFire)
		if enabledSince > 0 {
			t := time.UnixMilli(enabledSince)
			h.EnabledSince = &t
		}
		if lastMatch > 0 {
			t := time.UnixMilli(lastMatch)
			h.LastMatch = &t
		}
		if lastFire > 0 {
			t := time.UnixMilli(lastFire)
			h.LastFire = &t
		}
		s.scanNote("read rule statistics", s.db.QueryRow(`SELECT COALESCE(SUM(matches),0),COALESCE(SUM(alerts),0),COALESCE(SUM(shadow),0)
			FROM rule_daily WHERE rule=? AND day>=?`, r.Name, since),
			&h.Matches7d, &h.Alerts7d, &h.Shadow7d)
		if r.Enabled && h.LastMatch == nil && h.EnabledSince != nil && now.Sub(*h.EnabledSince) > time.Hour {
			h.Flags = append(h.Flags, "never_matched")
		}
		if h.Alerts7d >= 100 {
			h.Flags = append(h.Flags, "frequent")
		}
		if r.Enabled && r.Mode == "shadow" && h.Shadow7d > 0 {
			h.Flags = append(h.Flags, "shadow")
		}
		out = append(out, h)
	}
	return out
}
