package store

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// IncidentState represents the explicit lifecycle state of a physical incident row.
type IncidentState string

const (
	IncidentFiring   IncidentState = "firing"
	IncidentAcked    IncidentState = "acked"
	IncidentResolved IncidentState = "resolved"
)

const incidentSchema = `
CREATE TABLE IF NOT EXISTS incidents (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	rule             TEXT    NOT NULL,
	group_key        TEXT    NOT NULL,
	host             TEXT    NOT NULL DEFAULT '',
	addr             TEXT    NOT NULL DEFAULT '',
	severity         TEXT    NOT NULL DEFAULT 'warning',
	state            TEXT    NOT NULL, -- firing | acked | resolved
	version          INTEGER NOT NULL DEFAULT 1,
	first_seen_ms    INTEGER NOT NULL,
	last_seen_ms     INTEGER NOT NULL,
	occurrence_count INTEGER NOT NULL DEFAULT 1,
	suppressed_count INTEGER NOT NULL DEFAULT 0,
	flap_count       INTEGER NOT NULL DEFAULT 0,
	acked_by         TEXT    NOT NULL DEFAULT '',
	ack_comment      TEXT    NOT NULL DEFAULT '',
	acked_at_ms      INTEGER NOT NULL DEFAULT 0,
	silence_until_ms INTEGER NOT NULL DEFAULT 0,
	ack_permanent    INTEGER NOT NULL DEFAULT 0,
	resolved_at_ms   INTEGER NOT NULL DEFAULT 0,
	summary          TEXT    NOT NULL DEFAULT '',
	merged           TEXT    NOT NULL DEFAULT '',
	source           TEXT    NOT NULL DEFAULT '', -- where the alert came from: syslog, smart, snmp, system
	faults           TEXT    NOT NULL DEFAULT '', -- what is still down, one per line; see unknownFault
	resolved_by      TEXT    NOT NULL DEFAULT ''  -- one of the ResolvedBy constants or a user name
);
-- Guarantee at most one active (firing or acked) incident per (rule, group_key).
CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_active_key
	ON incidents(rule, group_key)
	WHERE state IN ('firing', 'acked');
CREATE INDEX IF NOT EXISTS idx_incidents_state_seen
	ON incidents(state, last_seen_ms DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_resolved_purge
	ON incidents(state, resolved_at_ms)
	WHERE state = 'resolved';
`

// incidentColumns are the columns added after the table first shipped (3.7.0).
var incidentColumns = []string{
	`ALTER TABLE incidents ADD COLUMN source TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE incidents ADD COLUMN faults TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE incidents ADD COLUMN resolved_by TEXT NOT NULL DEFAULT ''`,
}

// How an incident ended, when nobody closed it by hand.
const (
	ResolvedByRecovery  = "@recovery"  // a log or a measurement said so; user names cannot start like this
	ResolvedByQuiet     = "@quiet"     // nothing more was heard of it
	ResolvedByUnwatched = "@unwatched" // it is no longer monitored
)

// incidentFields are the columns scanIncidentRow reads.
const incidentFields = `id, rule, group_key, host, addr, severity, state, version,
	first_seen_ms, last_seen_ms, occurrence_count, suppressed_count, flap_count,
	acked_by, ack_comment, acked_at_ms, silence_until_ms, ack_permanent,
	resolved_at_ms, summary, merged, source, faults, resolved_by`

// Incident is a first-class stateful alert entity stored in the incidents table.
// Raw log samples stay in alerts/logs (never duplicated here).
type Incident struct {
	ID              int64         `json:"id"`
	Rule            string        `json:"rule"`
	Key             string        `json:"key"`
	Host            string        `json:"host,omitempty"`
	Addr            string        `json:"addr,omitempty"`
	Severity        string        `json:"severity"`
	State           IncidentState `json:"state"`
	Version         int64         `json:"version"`
	FirstSeen       time.Time     `json:"first_seen"`
	LastSeen        time.Time     `json:"last_seen"`
	OccurrenceCount int64         `json:"occurrence_count"`
	SuppressedCount int64         `json:"suppressed_count"`
	FlapCount       int64         `json:"flap_count"`
	AckedBy         string        `json:"acked_by,omitempty"`
	AckComment      string        `json:"ack_comment,omitempty"`
	AckedAt         *time.Time    `json:"acked_at,omitempty"`
	SilenceUntil    *time.Time    `json:"silence_until,omitempty"`
	AckPermanent    bool          `json:"ack_permanent,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	MTTASec         int64         `json:"mtta_sec,omitempty"`
	MTTRSec         int64         `json:"mttr_sec,omitempty"`
	Summary         string        `json:"summary,omitempty"`
	Merged          string        `json:"merged,omitempty"`
	Source          string        `json:"source,omitempty"`
	ResolvedBy      string        `json:"resolved_by,omitempty"` // @recovery, @quiet or a user name
	AutoRecovers    bool          `json:"auto_recovers"`         // whether it closes by itself when a recovery is seen
	Silenced        bool          `json:"-"`                     // whether a silence was in effect when it ended

	faults string
}

// IncidentStats summarizes active and recent incident health.
type IncidentStats struct {
	Firing      int   `json:"firing"`
	Acked       int   `json:"acked"`
	Resolved24h int   `json:"resolved_24h"`
	AvgMTTASec  int64 `json:"avg_mtta_sec"`
	AvgMTTRSec  int64 `json:"avg_mttr_sec"`
	TotalFlaps  int64 `json:"total_flaps"`
}

// DB exposes the underlying main SQLite database handle for co-located
// crash-safe persistence tables (such as the pre-notify digest buffer).
func (s *Store) DB() *sql.DB { return s.db }

// purgeIncidentsBefore removes resolved incidents older than cut (Unix ms).
// Active (firing or acked) incidents are never purged by retention.
func (s *Store) purgeIncidentsBefore(cut int64) {
	if _, err := s.db.Exec(
		`DELETE FROM incidents WHERE state = 'resolved' AND resolved_at_ms > 0 AND resolved_at_ms < ?`,
		cut,
	); err != nil {
		s.note("prune expired incidents", err)
	}
}

// syncIncidentOnAlert transitions the physical incidents table atomically whenever
// an alert (firing or recovery) passes through PrepareAlert.
func (s *Store) syncIncidentOnAlert(a *rules.Alert, silenced bool) {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	rule := strings.TrimSpace(a.Rule)
	key := strings.TrimSpace(a.Key)
	if rule == "" {
		return
	}
	at := a.Time.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atMs := ms(at)
	summary := strings.TrimSpace(a.Text)
	if summary == "" {
		summary = strings.TrimSpace(a.Message)
	}
	sev := cmp.Or(strings.TrimSpace(a.Severity), strings.TrimSpace(a.Level), "warning") // up to 3.7.2 the level of the device's log

	tx, err := s.db.Begin()
	if err != nil {
		s.note("incident sync begin", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := findActiveIncidentTx(tx, rule, key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.note("incident lookup", err)
		return
	}

	// Recovery closes the active incident cleanly without ever resurrecting acks.
	if a.Recovered {
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		resolvedMs := max(atMs, ms(cur.LastSeen))
		_, err = tx.Exec(`
			UPDATE incidents
			SET state = ?, version = version + 1, last_seen_ms = ?,
			    resolved_at_ms = ?, silence_until_ms = 0, faults = '', resolved_by = ?
			WHERE id = ?`,
			string(IncidentResolved), resolvedMs, resolvedMs, ResolvedByRecovery, cur.ID,
		)
		if err != nil {
			s.note("incident resolve", err)
			return
		}
		if err := tx.Commit(); err != nil {
			s.note("incident resolve commit", err)
		}
		s.forgetFaults(cur.ID)
		return
	}

	// No active incident: insert a fresh one, firing, or acknowledged when an acknowledgement still silences it.
	if errors.Is(err, sql.ErrNoRows) {
		faults := addFaults("", a.Faults)
		state, ackedMs, suppressed := IncidentFiring, int64(0), 0
		if silenced {
			state, ackedMs, suppressed = IncidentAcked, atMs, 1
		}
		res, err := tx.Exec(`
			INSERT INTO incidents (
				rule, group_key, host, addr, severity, state, version,
				first_seen_ms, last_seen_ms, occurrence_count, suppressed_count,
				acked_by, ack_comment, acked_at_ms, ack_permanent,
				summary, merged, source, faults
			) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rule, key, a.Host, a.Addr, sev, string(state),
			atMs, atMs, max(1, a.Count), suppressed,
			a.AckedBy, a.AckNote, ackedMs, a.AckPermanent,
			summary, a.Merged, a.Source, faults,
		)
		if err != nil {
			s.note("incident insert", err)
			return
		}
		if err := tx.Commit(); err != nil {
			s.note("incident insert commit", err)
			return
		}
		if id, err := res.LastInsertId(); err == nil {
			s.rememberFaults(id, faults)
		}
		return
	}

	// Active incident exists (firing or acked).
	newLastMs := max(atMs, ms(cur.LastSeen))
	merged := cur.Merged
	if a.Merged != "" {
		merged = a.Merged
	}
	if cur.faults == "" {
		cur.faults = unknownFault // recorded before faults were kept, or by an alert that named none
	}
	faults := addFaults(cur.faults, a.Faults)

	if cur.State == IncidentAcked {
		var ackedMs int64
		if cur.AckedAt != nil {
			ackedMs = ms(*cur.AckedAt)
		}
		stayAcked := silenced || cur.AckPermanent || atMs <= ackedMs ||
			(cur.SilenceUntil != nil && at.Before(*cur.SilenceUntil))

		if stayAcked {
			_, err = tx.Exec(`
				UPDATE incidents
				SET version = version + 1, last_seen_ms = ?,
				    occurrence_count = occurrence_count + 1,
				    suppressed_count = suppressed_count + 1,
				    merged = ?, faults = ?
				WHERE id = ?`,
				newLastMs, merged, faults, cur.ID,
			)
		} else {
			_, err = tx.Exec(`
				UPDATE incidents
				SET state = ?, version = version + 1, last_seen_ms = ?,
				    occurrence_count = occurrence_count + 1,
				    flap_count = flap_count + 1,
				    severity = ?, summary = ?, merged = ?, faults = ?
				WHERE id = ?`,
				string(IncidentFiring), newLastMs, sev, summary, merged, faults, cur.ID,
			)
		}
	} else {
		_, err = tx.Exec(`
			UPDATE incidents
			SET version = version + 1, last_seen_ms = ?,
			    occurrence_count = occurrence_count + 1,
			    severity = ?, summary = ?, merged = ?, faults = ?
			WHERE id = ?`,
			newLastMs, sev, summary, merged, faults, cur.ID,
		)
	}
	if err != nil {
		s.note("incident update", err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.note("incident update commit", err)
		return
	}
	s.rememberFaults(cur.ID, faults)
}

// syncIncidentOnAckTx updates the active incident inside the caller's ack transaction
// so alert_acks and incidents never diverge.
func syncIncidentOnAckTx(tx *sql.Tx, rule, key, by, comment string, since, until, now time.Time, permanent bool) error {
	cur, err := findActiveIncidentTx(tx, rule, key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var prevAckMs int64
	if cur.AckedAt != nil {
		prevAckMs = ms(*cur.AckedAt)
	}
	ackMs := max(ms(now), ms(since), ms(cur.LastSeen), prevAckMs)
	var untilMs int64
	if !permanent && !until.IsZero() {
		untilMs = ms(until)
	}
	permInt := 0
	if permanent {
		permInt = 1
	}
	_, err = tx.Exec(`
		UPDATE incidents
		SET state = ?, version = version + 1, acked_by = ?, ack_comment = ?,
		    acked_at_ms = ?, silence_until_ms = ?, ack_permanent = ?
		WHERE id = ?`,
		string(IncidentAcked), strings.TrimSpace(by), strings.TrimSpace(comment),
		ackMs, untilMs, permInt, cur.ID,
	)
	return err
}

// syncIncidentOnUnackTx returns an ACKED incident to FIRING inside the caller's transaction.
func syncIncidentOnUnackTx(tx *sql.Tx, rule, key string) error {
	_, err := tx.Exec(`
		UPDATE incidents
		SET state = ?, version = version + 1, acked_by = '', ack_comment = '',
		    silence_until_ms = 0, ack_permanent = 0
		WHERE rule = ? AND group_key = ? AND state = ?`,
		string(IncidentFiring), strings.TrimSpace(rule), strings.TrimSpace(key), string(IncidentAcked),
	)
	return err
}

// ListIncidents returns incidents filtered by state ("active", "firing", "acked", "resolved", or "" for all).
func (s *Store) ListIncidents(stateFilter string, limit int) []Incident {
	return s.ListIncidentsSince(stateFilter, time.Time{}, limit)
}

// ListIncidentsSince leaves out those that ended before a time.
func (s *Store) ListIncidentsSince(stateFilter string, since time.Time, limit int) []Incident {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT ` + incidentFields + ` FROM incidents WHERE (state <> 'resolved' OR resolved_at_ms >= ?)`
	args := []any{int64(0)}
	if !since.IsZero() {
		args[0] = ms(since)
	}
	switch strings.ToLower(strings.TrimSpace(stateFilter)) {
	case "active":
		query += ` AND state IN ('firing', 'acked')`
	case "firing", "acked", "resolved":
		query += ` AND state = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(stateFilter)))
	}
	query += ` ORDER BY CASE state WHEN 'firing' THEN 0 WHEN 'acked' THEN 1 ELSE 2 END, last_seen_ms DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		s.note("list incidents", err)
		return nil
	}
	defer func() { _ = rows.Close() }()

	out := make([]Incident, 0)
	for rows.Next() {
		in, err := scanIncidentRow(rows)
		if err != nil {
			s.note("list incidents", err)
			continue
		}
		out = append(out, in)
	}
	s.note("list incidents", rows.Err())
	return out
}

// IncidentStats computes summary counts and average MTTA/MTTR over the last 24 hours.
func (s *Store) IncidentStats(now time.Time) IncidentStats {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var st IncidentStats
	cut24h := ms(now.Add(-24 * time.Hour))

	count := func(dst any, query string, args ...any) {
		if err := s.db.QueryRow(query, args...).Scan(dst); err != nil {
			log.Printf("incident stats query failed: %v", err)
		}
	}
	count(&st.Firing, `SELECT COUNT(*) FROM incidents WHERE state = 'firing'`)
	count(&st.Acked, `SELECT COUNT(*) FROM incidents WHERE state = 'acked'`)
	count(&st.Resolved24h, `SELECT COUNT(*) FROM incidents WHERE state = 'resolved' AND resolved_at_ms >= ?`, cut24h)
	if err := s.db.QueryRow("SELECT COALESCE(SUM(flap_count), 0) FROM incidents WHERE state IN ('firing', 'acked')").Scan(&st.TotalFlaps); err != nil {
		log.Printf("incident stats query failed: %v", err)
	}

	var avgMTTAMs, avgMTTRMs sql.NullFloat64
	if err := s.db.QueryRow(`
		SELECT AVG(acked_at_ms - first_seen_ms)
		FROM incidents
		WHERE acked_at_ms > first_seen_ms AND last_seen_ms >= ?`, cut24h).Scan(&avgMTTAMs); err != nil {
		log.Printf("incident stats query failed: %v", err)
	}
	if err := s.db.QueryRow(`
		SELECT AVG(resolved_at_ms - first_seen_ms)
		FROM incidents
		WHERE state = 'resolved' AND resolved_at_ms > first_seen_ms AND resolved_at_ms >= ? AND resolved_by NOT IN (?, ?)`, cut24h, ResolvedByQuiet, ResolvedByUnwatched).Scan(&avgMTTRMs); err != nil {
		log.Printf("incident stats query failed: %v", err)
	}
	if avgMTTAMs.Valid {
		st.AvgMTTASec = int64(avgMTTAMs.Float64 / 1000)
	}
	if avgMTTRMs.Valid {
		st.AvgMTTRSec = int64(avgMTTRMs.Float64 / 1000)
	}
	return st
}

// AckIncidentByID acknowledges an active incident by its numeric ID atomically.
func (s *Store) AckIncidentByID(id int64, by, comment string, until, now time.Time, permanent bool) (Incident, error) {
	var rule, key, state string
	err := s.db.QueryRow(`SELECT rule, group_key, state FROM incidents WHERE id = ?`, id).Scan(&rule, &key, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, fmt.Errorf("incident %d not found", id)
	}
	if err != nil {
		return Incident{}, err
	}
	if IncidentState(state) == IncidentResolved {
		return Incident{}, fmt.Errorf("incident %d is already resolved", id)
	}
	if _, err := s.AckAlertAt(rule, key, by, comment, until, now, permanent, time.Time{}); err != nil {
		return Incident{}, err
	}
	return s.GetIncident(id)
}

// ResolveIncidentByID resolves an active incident on behalf of a user and clears any timed silence atomically.
func (s *Store) ResolveIncidentByID(id int64, by string, now time.Time) (Incident, error) {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Incident{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var rule, key, state string
	err = tx.QueryRow(`SELECT rule, group_key, state FROM incidents WHERE id = ?`, id).Scan(&rule, &key, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, fmt.Errorf("incident %d not found", id)
	}
	if err != nil {
		return Incident{}, err
	}
	if IncidentState(state) != IncidentResolved {
		nowMs := ms(now)
		if _, err = tx.Exec(`
			UPDATE incidents
			SET state = ?, version = version + 1, resolved_at_ms = ?,
			    last_seen_ms = MAX(last_seen_ms, ?), silence_until_ms = 0, faults = '', resolved_by = ?
			WHERE id = ?`,
			string(IncidentResolved), nowMs, nowMs, strings.TrimSpace(by), id,
		); err != nil {
			return Incident{}, err
		}
		if _, err = tx.Exec(`UPDATE alert_acks SET until = 0 WHERE rule = ? AND key = ? AND permanent = 0`, rule, key); err != nil {
			return Incident{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Incident{}, err
	}
	s.forgetFaults(id)
	return s.GetIncident(id)
}

// GetIncident fetches a single incident by ID.
func (s *Store) GetIncident(id int64) (Incident, error) {
	row := s.db.QueryRow(`SELECT `+incidentFields+` FROM incidents WHERE id = ?`, id)
	return scanIncidentRow(row)
}

func findActiveIncidentTx(tx *sql.Tx, rule, key string) (Incident, error) {
	row := tx.QueryRow(`SELECT `+incidentFields+` FROM incidents
		WHERE rule = ? AND group_key = ? AND state IN ('firing', 'acked')`,
		rule, key,
	)
	return scanIncidentRow(row)
}

type incidentScanner interface {
	Scan(dest ...any) error
}

func scanIncidentRow(sc incidentScanner) (Incident, error) {
	var (
		in                                   Incident
		stateStr                             string
		firstMs, lastMs, ackMs, silMs, resMs int64
		permInt                              int
	)
	err := sc.Scan(
		&in.ID, &in.Rule, &in.Key, &in.Host, &in.Addr, &in.Severity, &stateStr, &in.Version,
		&firstMs, &lastMs, &in.OccurrenceCount, &in.SuppressedCount, &in.FlapCount,
		&in.AckedBy, &in.AckComment, &ackMs, &silMs, &permInt,
		&resMs, &in.Summary, &in.Merged, &in.Source, &in.faults, &in.ResolvedBy,
	)
	if err != nil {
		return Incident{}, err
	}
	in.State = IncidentState(stateStr)
	in.AutoRecovers = in.State != IncidentResolved && (in.faults != "" && !strings.Contains(in.faults, unknownFault) || in.Source != "" && in.Source != "syslog" && in.Source != "smart")
	in.FirstSeen = unms(firstMs)
	in.LastSeen = unms(lastMs)
	if ackMs > 0 {
		t := unms(ackMs)
		in.AckedAt = &t
		if ackMs > firstMs {
			in.MTTASec = (ackMs - firstMs) / 1000
		}
	}
	if silMs > 0 {
		t := unms(silMs)
		in.SilenceUntil = &t
	}
	in.AckPermanent = permInt != 0
	if resMs > 0 {
		t := unms(resMs)
		in.ResolvedAt = &t
		if resMs > firstMs {
			in.MTTRSec = (resMs - firstMs) / 1000
		}
	}
	return in, nil
}
