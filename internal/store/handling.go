package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Alert handling: acknowledge (ack) and maintenance windows / muting (mute), matching Zabbix acknowledge and
// maintenance and Nightingale mute rules. Principle: never silently swallow an alert -- acked/muted alerts are still
// stored with a marker, only the notification is held; the state stays visible in the alert list and the handling page.
//
// An ack identifies the event by "rule + group key" (the same grouping as engine cooldown and correlation merging).
// By default an ack covers every current card of the same rule+key at or before its since
// time, with no silence: later firings still notify. The acker may
// explicitly choose a silence duration (until); only then are repeat firings held, until that time or recovery
// (recovery ends the silence but keeps the ack, so acknowledged cards never reappear as unacknowledged).
// A permanent ack is a further explicit opt-in ("this kind no longer notifies"): every later firing is held
// and recovery does not clear it; only a manual unack does.
// A mute is scoped by rule and/or device (both empty = everything) and expires automatically when its time comes.

const handlingSchema = `
CREATE TABLE IF NOT EXISTS alert_acks (
	rule       TEXT NOT NULL,
	key        TEXT NOT NULL,
	acked_by   TEXT NOT NULL,
	comment    TEXT NOT NULL DEFAULT '',
	since      INTEGER NOT NULL, -- ack covers same rule+key cards at or before this time
	created_at INTEGER NOT NULL,
	until      INTEGER NOT NULL DEFAULT 0, -- silence expiry; 0 = no silence, later firings still notify
	permanent  INTEGER NOT NULL DEFAULT 0, -- 1 = permanent: this kind no longer notifies, recovery does not clear it
	PRIMARY KEY (rule, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert_mutes (
	id         INTEGER PRIMARY KEY,
	rule       TEXT NOT NULL DEFAULT '', -- empty = all rules
	host       TEXT NOT NULL DEFAULT '', -- empty = all devices (matches device name, address or group key)
	starts_at  INTEGER NOT NULL,
	ends_at    INTEGER NOT NULL,
	reason     TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`

// Ack is one active acknowledgement.
type Ack struct {
	Rule      string     `json:"rule"`
	Key       string     `json:"key"`
	AckedBy   string     `json:"acked_by"`
	Comment   string     `json:"comment,omitempty"`
	Since     time.Time  `json:"since"`
	CreatedAt time.Time  `json:"created_at"`
	Until     *time.Time `json:"until,omitempty"`     // silence expiry; empty = no silence, later firings still notify
	Permanent bool       `json:"permanent,omitempty"` // true = this kind no longer notifies; recovery does not clear it, only a manual unack does
}

// Mute is one maintenance window / mute scope.
type Mute struct {
	ID        int64     `json:"id"`
	Rule      string    `json:"rule,omitempty"` // empty = all rules
	Host      string    `json:"host,omitempty"` // empty = all devices
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	Reason    string    `json:"reason,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Active    bool      `json:"active"` // whether it is in effect at the current moment
}

func ms(t time.Time) int64 { return t.UnixMilli() }
func unms(v int64) time.Time {
	return time.UnixMilli(v)
}

// AckAlert acknowledges one event (rule+group key). Re-acking updates the acker/note/expiry.
// A zero until means no silence: current same-group cards are marked, later firings still notify.
func (s *Store) AckAlert(rule, key, by, comment string, until, now time.Time) (Ack, error) {
	return s.AckAlertAt(rule, key, by, comment, until, now, false, time.Time{})
}

// AckAlertAt acknowledges one event; permanent=true means "this kind no longer notifies"
// (recovery does not clear it, and any until is dropped: permanent has no expiry).
// A non-zero sinceOverride earlier than the event's most recent alert pins since to
// that time, so the ack covers same-group cards at or before it instead of every
// current card; the UI passes the latest unacked card time so one ack clears the group.
func (s *Store) AckAlertAt(rule, key, by, comment string, until, now time.Time, permanent bool, sinceOverride time.Time) (Ack, error) {
	rule, key, comment = strings.TrimSpace(rule), strings.TrimSpace(key), strings.TrimSpace(comment)
	if rule == "" || key == "" {
		return Ack{}, fmt.Errorf("acknowledgement requires rule and key (the alert's rule name and group key)")
	}
	if len([]rune(comment)) > 500 {
		return Ack{}, fmt.Errorf("the acknowledgement note is too long (at most 500 characters)")
	}
	if permanent {
		until = time.Time{}
	} else if !until.IsZero() && !until.After(now) {
		return Ack{}, fmt.Errorf("the silence expiry must be in the future; omit it for no silence")
	}
	// since takes the time of the event's most recent alert, so the acked one is marked acknowledged too;
	// with no alert record yet it uses now (pre-ack, affecting only later firings).
	since := now
	var last int64
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(ts),0) FROM alerts WHERE rule=? AND key=?`, rule, key).Scan(&last); err == nil && last > 0 {
		since = unms(last)
	}
	if !sinceOverride.IsZero() && sinceOverride.Before(since) {
		since = sinceOverride
	}
	// One ack row per (rule, key): a re-ack overwrites it, so since must
	// never move in a direction that un-covers cards an earlier ack
	// covered. For a plain/timed ack coverage is "at or before since", so
	// since only moves forward; overwriting it backward (a stale page or
	// an API client acking an older card) resurrects the newer cards as
	// unacknowledged, and acking those resurrects the older ones in turn.
	// For a permanent ack coverage is everything, and the recorded start
	// keeps the earliest since instead.
	var prevSince int64
	if err := s.db.QueryRow(`SELECT since FROM alert_acks WHERE rule=? AND key=?`, rule, key).Scan(&prevSince); err == nil && prevSince > 0 {
		ps := unms(prevSince)
		if permanent && ps.Before(since) {
			since = ps
		}
		if !permanent && ps.After(since) {
			since = ps
		}
	}
	var untilMs int64
	if !until.IsZero() {
		untilMs = ms(until)
	}
	permInt := 0
	if permanent {
		permInt = 1
	}
	s.incMu.Lock()
	defer s.incMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return Ack{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`INSERT INTO alert_acks(rule,key,acked_by,comment,since,created_at,until,permanent) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(rule,key) DO UPDATE SET acked_by=excluded.acked_by, comment=excluded.comment,
			since=excluded.since, created_at=excluded.created_at, until=excluded.until, permanent=excluded.permanent`,
		rule, key, by, comment, ms(since), ms(now), untilMs, permInt); err != nil {
		return Ack{}, err
	}
	if err = syncIncidentOnAckTx(tx, rule, key, by, comment, since, until, now, permanent); err != nil {
		return Ack{}, err
	}
	if err = tx.Commit(); err != nil {
		return Ack{}, err
	}
	a := Ack{Rule: rule, Key: key, AckedBy: by, Comment: comment, Since: since, CreatedAt: now, Permanent: permanent}
	if !until.IsZero() {
		a.Until = &until
	}
	return a, nil
}

// Unack cancels an acknowledgement; returns whether one existed.
func (s *Store) Unack(rule, key string) bool {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	rule, key = strings.TrimSpace(rule), strings.TrimSpace(key)
	tx, err := s.db.Begin()
	if err != nil {
		s.note("cancel acknowledgement", err)
		return false
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`DELETE FROM alert_acks WHERE rule=? AND key=?`, rule, key)
	if err != nil {
		s.note("cancel acknowledgement", err)
		return false
	}
	n, err := res.RowsAffected()
	s.note("cancel acknowledgement", err)
	if n > 0 {
		if err := syncIncidentOnUnackTx(tx, rule, key); err != nil {
			s.note("cancel incident acknowledgement", err)
			return false
		}
	}
	if err := tx.Commit(); err != nil {
		s.note("cancel acknowledgement commit", err)
		return false
	}
	return n > 0
}

// clearAckSilence ends an ack's silence window on recovery without
// deleting the ack: the acknowledged cards stay acknowledged, and the
// next incident firing notifies as usual.
func (s *Store) clearAckSilence(rule, key string) {
	_, err := s.db.Exec(`UPDATE alert_acks SET until=0 WHERE rule=? AND key=? AND permanent=0`,
		strings.TrimSpace(rule), strings.TrimSpace(key))
	s.note("clear acknowledgement silence on recovery", err)
}

// Acks lists acknowledgements. An expired silence still marks the alert that was acknowledged,
// so records are kept until unacked or superseded by a newer ack of the same event.
func (s *Store) Acks(now time.Time) []Ack {
	rows, err := s.db.Query(`SELECT rule,key,acked_by,comment,since,created_at,until,permanent FROM alert_acks ORDER BY created_at DESC`)
	if err != nil {
		s.note("read acknowledgements", err)
		return nil
	}
	defer rows.Close()
	out := []Ack{}
	for rows.Next() {
		var a Ack
		var since, created, until int64
		var perm int
		if err := rows.Scan(&a.Rule, &a.Key, &a.AckedBy, &a.Comment, &since, &created, &until, &perm); err != nil {
			s.note("read acknowledgements", err)
			continue
		}
		a.Since, a.CreatedAt, a.Permanent = unms(since), unms(created), perm != 0
		if until > 0 {
			u := unms(until)
			a.Until = &u
		}
		out = append(out, a)
	}
	return out
}

// ackFor returns the ack record and whether it holds a notification at the given time:
// a permanent ack always holds; a timed silence holds only until its expiry.
// No silence (until=0, not permanent) or an expired silence never holds a notification.
func (s *Store) ackFor(rule, key string, at time.Time) (Ack, bool) {
	var a Ack
	var since, created, until int64
	var perm int
	rule, key = strings.TrimSpace(rule), strings.TrimSpace(key)
	err := s.db.QueryRow(`SELECT acked_by,comment,since,created_at,until,permanent FROM alert_acks WHERE rule=? AND key=?`, rule, key).
		Scan(&a.AckedBy, &a.Comment, &since, &created, &until, &perm)
	if err != nil {
		return a, false
	}
	a.Rule, a.Key, a.Since, a.CreatedAt, a.Permanent = rule, key, unms(since), unms(created), perm != 0
	if until > 0 {
		u := unms(until)
		a.Until = &u
	}
	return a, a.Permanent || (until > 0 && at.Before(unms(until)))
}

// CreateMute creates a maintenance window. An over-wide/over-long scope only warns, never blocks (same principle as the logic checks).
func (s *Store) CreateMute(m Mute, now time.Time) (Mute, []string, error) {
	m.Rule, m.Host, m.Reason = strings.TrimSpace(m.Rule), strings.TrimSpace(m.Host), strings.TrimSpace(m.Reason)
	if m.StartsAt.IsZero() {
		m.StartsAt = now
	}
	if !m.EndsAt.After(m.StartsAt) {
		return m, nil, fmt.Errorf("the maintenance window must end after it starts")
	}
	if m.EndsAt.Sub(m.StartsAt) > 90*24*time.Hour {
		return m, nil, fmt.Errorf("a maintenance window lasts at most 90 days; to stop alerting for longer, disable the rule so that the suppression is not forgotten")
	}
	if len([]rune(m.Reason)) > 500 {
		return m, nil, fmt.Errorf("the maintenance reason is too long (at most 500 characters)")
	}
	res, err := s.db.Exec(`INSERT INTO alert_mutes(rule,host,starts_at,ends_at,reason,created_by,created_at) VALUES(?,?,?,?,?,?,?)`,
		m.Rule, m.Host, ms(m.StartsAt), ms(m.EndsAt), m.Reason, m.CreatedBy, ms(now))
	if err != nil {
		return m, nil, err
	}
	if m.ID, err = res.LastInsertId(); err != nil {
		return m, nil, err
	}
	m.CreatedAt = now
	m.Active = !now.Before(m.StartsAt) && now.Before(m.EndsAt)
	var warns []string
	if m.Rule == "" && m.Host == "" {
		warns = append(warns, "this maintenance window suppresses notifications of every rule on every device (alerts are still recorded and marked as suppressed)")
	}
	if m.EndsAt.Sub(m.StartsAt) > 7*24*time.Hour {
		warns = append(warns, "the maintenance window exceeds 7 days; matching alerts are not notified meanwhile. It ends automatically and can be deleted earlier")
	}
	return m, warns, nil
}

// Mutes lists unfinished maintenance windows (in effect + not yet started); finished ones are cleared along the way.
func (s *Store) Mutes(now time.Time) []Mute {
	s.execNote("clean up ended maintenance windows", `DELETE FROM alert_mutes WHERE ends_at<=?`, ms(now))
	rows, err := s.db.Query(`SELECT id,rule,host,starts_at,ends_at,reason,created_by,created_at FROM alert_mutes ORDER BY starts_at`)
	if err != nil {
		s.note("read maintenance windows", err)
		return nil
	}
	defer rows.Close()
	out := []Mute{}
	for rows.Next() {
		var m Mute
		var starts, ends, created int64
		if err := rows.Scan(&m.ID, &m.Rule, &m.Host, &starts, &ends, &m.Reason, &m.CreatedBy, &created); err != nil {
			s.note("read maintenance windows", err)
			continue
		}
		m.StartsAt, m.EndsAt, m.CreatedAt = unms(starts), unms(ends), unms(created)
		m.Active = !now.Before(m.StartsAt) && now.Before(m.EndsAt)
		out = append(out, m)
	}
	return out
}

// DeleteMute ends a maintenance window early; returns whether one existed.
func (s *Store) DeleteMute(id int64) bool {
	res, err := s.db.Exec(`DELETE FROM alert_mutes WHERE id=?`, id)
	if err != nil {
		s.note("delete maintenance window", err)
		return false
	}
	n, err := res.RowsAffected()
	s.note("delete maintenance window", err)
	return n > 0
}

// Held reports whether an alert waiting to be sent has been silenced meanwhile: by a maintenance window, or by an
// acknowledgement that asks for silence.
func (s *Store) Held(a *rules.Alert, now time.Time) bool {
	if s.mutedAt(a, now) {
		return true
	}
	_, silenced := s.ackFor(a.Rule, a.Key, now)
	return silenced
}

func (s *Store) mutedAt(a *rules.Alert, at time.Time) bool {
	rows, err := s.db.Query(`SELECT rule,host FROM alert_mutes WHERE starts_at<=? AND ends_at>?`, ms(at), ms(at))
	if err != nil {
		s.note("read maintenance windows", err) // fail open: an unreadable window does not mute the alert
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var rule, host string
		if err := rows.Scan(&rule, &host); err != nil {
			s.note("read maintenance windows", err)
			continue
		}
		if rule != "" && rule != a.Rule {
			continue
		}
		if host != "" && host != a.Host && host != a.Addr && host != a.Key {
			continue
		}
		return true
	}
	return false
}

// PrepareAlert applies handling state before an alert is stored/notified: marks it muted/acked,
// and returns whether to notify. Shadow and no-notify info records are unaffected by handling (they never notify, and get no handling marker).
// Only an ack with a silence still in effect, or a permanent ack, holds a notification (and marks
// repeat firings acknowledged); a plain ack covers current same-group cards only, so the next
// firing notifies as usual. A recovery alert inside a silence is itself not sent (the acker already knows)
// and ends the silence, so the next incident notifies again; the ack row itself is kept, or the
// acknowledged cards would reappear as unacknowledged. A permanent ack is untouched by recovery.
func (s *Store) PrepareAlert(a *rules.Alert) bool {
	if a.Shadow || a.NoNotify {
		return false
	}
	if s.mutedAt(a, a.Time) {
		a.Muted = true
	}
	silenced := false
	if ack, ok := s.ackFor(a.Rule, a.Key, a.Time); ok {
		silenced = true
		a.AckedBy, a.AckNote, a.AckPermanent = ack.AckedBy, ack.Comment, ack.Permanent
		if a.Recovered && !ack.Permanent {
			s.clearAckSilence(a.Rule, a.Key)
		}
	}
	s.syncIncidentOnAlert(a, silenced)
	return !a.Muted && !silenced
}

// ackCovers reports whether an ack marks an alert at time t: every card of the
// same (rule, key) at or before Since (so acking a group clears all cards up to
// the acknowledged time in one click without re-surfacing older ones), a repeat
// firing inside an explicitly chosen silence window, or any firing under a
// permanent ack. Later firings outside the silence still notify as usual.
func ackCovers(ack Ack, t time.Time) bool {
	if ack.Permanent {
		return true
	}
	if t.UnixMilli() <= ack.Since.UnixMilli() {
		return true
	}
	return ack.Until != nil && t.UnixMilli() > ack.Since.UnixMilli() && t.Before(*ack.Until)
}

// overlayAcks adds ack state to an alert list: every same-group card at or before the
// ack's since shows acknowledged; repeat firings after it show acknowledged only while
// an explicitly chosen silence covers them, or always under a permanent ack. An alert already stored with an ack marker still gets the current
// permanent flag copied over when the ack covers it (e.g. upgraded to permanent afterwards).
func (s *Store) overlayAcks(alerts []rules.Alert, now time.Time) {
	acks := s.Acks(now)
	if len(acks) == 0 {
		return
	}
	byID := map[string]Ack{}
	for _, a := range acks {
		byID[a.Rule+"\x00"+a.Key] = a
	}
	for i := range alerts {
		if alerts[i].Shadow || alerts[i].NoNotify {
			continue
		}
		if ack, ok := byID[strings.TrimSpace(alerts[i].Rule)+"\x00"+strings.TrimSpace(alerts[i].Key)]; ok && ackCovers(ack, alerts[i].Time) {
			alerts[i].AckedBy, alerts[i].AckNote, alerts[i].AckPermanent = ack.AckedBy, ack.Comment, ack.Permanent
		}
	}
}
