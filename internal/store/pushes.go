package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// The delivery log: every notification that went out, the alerts it stood for (alerts.push_id)
// and how each channel took it.
const pushSchema = `
CREATE TABLE IF NOT EXISTS pushes (
	id        INTEGER PRIMARY KEY,
	ts        INTEGER NOT NULL,           -- when it went to the channels, Unix milliseconds
	group_key TEXT    NOT NULL,           -- the digest it belongs to, see rules.Digest
	rule      TEXT    NOT NULL,
	host      TEXT    NOT NULL,
	addr      TEXT    NOT NULL,
	severity  TEXT    NOT NULL,
	merged    TEXT    NOT NULL,
	recovered INTEGER NOT NULL,
	alerts    INTEGER NOT NULL,           -- how many alerts are in it
	hits      INTEGER NOT NULL,           -- how many log lines set them off
	targets   TEXT    NOT NULL,           -- what they are about, one a line
	parts     TEXT    NOT NULL            -- the messages, JSON: []rules.Alert
);
CREATE INDEX IF NOT EXISTS pushes_ts ON pushes(ts);
CREATE TABLE IF NOT EXISTS push_channels (
	push_id INTEGER NOT NULL,
	n       INTEGER NOT NULL,             -- its place among the channels switched on at the time
	key     TEXT    NOT NULL,             -- notify.Key: tells channels apart without their secrets
	name    TEXT    NOT NULL,
	type    TEXT    NOT NULL,
	state   TEXT    NOT NULL,             -- sending, retrying, ok, failed, stopped
	parts   INTEGER NOT NULL DEFAULT 0,   -- messages delivered
	tries   INTEGER NOT NULL DEFAULT 0,
	error   TEXT    NOT NULL DEFAULT '',
	ts      INTEGER NOT NULL,             -- when the state last changed
	PRIMARY KEY (push_id, n)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS push_channels_open ON push_channels(state) WHERE state IN ('sending','retrying');
`

// The states a delivery can be in; the notify package names them, except for the last one.
const (
	pushOpen    = `('sending','retrying')`
	pushBad     = `('failed','stopped')`
	pushStopped = "stopped" // Logbell went down before the outcome was known
)

// Push is one notification in the delivery log.
type Push struct {
	ID          int64         `json:"id"`
	Time        time.Time     `json:"time"`
	Group       string        `json:"group"`
	Rule        string        `json:"rule"`
	Host        string        `json:"host"`
	Addr        string        `json:"addr"`
	Severity    string        `json:"severity"`
	Merged      string        `json:"merged,omitempty"`
	Recovered   bool          `json:"recovered,omitempty"`
	Alerts      int           `json:"alerts"`
	Hits        int           `json:"hits"`
	Targets     []string      `json:"targets"` // the first few, see TargetCount
	TargetCount int           `json:"target_count"`
	Line        string        `json:"line"` // the first log line in it, or its text when no log set it off
	Messages    int           `json:"messages"`
	Channels    []PushChannel `json:"channels"`
}

// PushChannel is how one channel took a notification.
type PushChannel struct {
	N     int       `json:"n"`
	Key   string    `json:"-"`
	Name  string    `json:"name"`
	Type  string    `json:"type"`
	State string    `json:"state"`
	Parts int       `json:"parts"` // messages delivered
	Tries int       `json:"tries"`
	Error string    `json:"error,omitempty"`
	Time  time.Time `json:"time"`
}

// shownTargets is how many targets a listed notification names.
const shownTargets = 12

// NewPush describes a notification that is about to go to these channels.
func NewPush(d rules.Digest, chans []PushChannel, now time.Time) Push {
	p := Push{Time: now, Group: d.Group, Alerts: d.Alerts, Hits: d.Hits, Targets: []string{}, Messages: len(d.Parts), Channels: chans}
	for _, t := range d.Targets {
		if t = strings.Join(strings.Fields(t), " "); t != "" { // kept one a line
			p.Targets = append(p.Targets, t)
		}
	}
	p.TargetCount = len(p.Targets)
	if len(d.Parts) > 0 {
		a := d.Parts[0]
		p.Rule, p.Host, p.Addr, p.Severity, p.Merged, p.Recovered = a.Rule, a.Host, a.Addr, a.Severity, a.Merged, a.Recovered
		p.Line = firstNonEmpty(a.Message, a.Text)
	}
	return p
}

// Shorten leaves only the first targets, for a list.
func (p *Push) Shorten() { p.Targets = p.Targets[:min(shownTargets, len(p.Targets))] }

// AddPush writes a notification that is about to go out into the delivery log.
func (s *Store) AddPush(d rules.Digest, chans []PushChannel, now time.Time) (int64, error) {
	p := NewPush(d, chans, now)
	parts, err := json.Marshal(d.Parts)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.inTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO pushes(ts,group_key,rule,host,addr,severity,merged,recovered,alerts,hits,targets,parts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			now.UnixMilli(), p.Group, p.Rule, p.Host, p.Addr, p.Severity, p.Merged, p.Recovered, p.Alerts, p.Hits, strings.Join(p.Targets, "\n"), string(parts))
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		for i, c := range chans {
			if _, err := tx.Exec(`INSERT INTO push_channels(push_id,n,key,name,type,state,ts) VALUES(?,?,?,?,?,'sending',?)`, id, i, c.Key, c.Name, c.Type, now.UnixMilli()); err != nil {
				return err
			}
		}
		for rows := d.Rows; len(rows) > 0; {
			n := min(500, len(rows))
			args := []any{id}
			for _, r := range rows[:n] {
				args = append(args, r)
			}
			if _, err := tx.Exec(`UPDATE alerts SET push_id = ? WHERE id IN `+placeholders(1, n), args...); err != nil {
				return err
			}
			rows = rows[n:]
		}
		return nil
	})
	return id, err
}

func (s *Store) inTx(f func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// SetPushChannel records how far a channel got with a notification.
func (s *Store) SetPushChannel(id int64, c PushChannel, now time.Time) error {
	_, err := s.db.Exec(`UPDATE push_channels SET state=?, parts=?, tries=?, error=?, ts=? WHERE push_id=? AND n=?`, c.State, c.Parts, c.Tries, c.Error, now.UnixMilli(), id, c.N)
	return err
}

// ErrPushBusy says that a channel has the notification already or is getting it right now.
var ErrPushBusy = errors.New("this channel already has the message, or it is being sent right now")

// ReopenPush takes up the delivery to one channel again, which only one caller at a time can do. It returns the
// messages and what the channel has of them so far.
func (s *Store) ReopenPush(id int64, n int, now time.Time) (parts []rules.Alert, c PushChannel, err error) {
	var raw string
	err = s.inTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE push_channels SET state='sending', ts=? WHERE push_id=? AND n=? AND state IN `+pushBad, now.UnixMilli(), id, n)
		if err != nil {
			return err
		}
		took, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT p.parts, c.n, c.key, c.name, c.type, c.parts, c.tries, c.error FROM push_channels c JOIN pushes p ON p.id = c.push_id WHERE c.push_id=? AND c.n=?`, id, n).
			Scan(&raw, &c.N, &c.Key, &c.Name, &c.Type, &c.Parts, &c.Tries, &c.Error); err != nil {
			return err
		}
		if took == 0 {
			return ErrPushBusy
		}
		return json.Unmarshal([]byte(raw), &parts)
	})
	return parts, c, err
}

// PushRef names one channel's delivery of one notification.
type PushRef struct {
	ID int64
	N  int
}

// StopPushes marks the deliveries that an earlier run of Logbell left unfinished as stopped, and returns those
// of notifications sent since then, oldest first.
func (s *Store) StopPushes(since time.Time) ([]PushRef, error) {
	rows, err := s.db.Query(`SELECT c.push_id, c.n FROM push_channels c JOIN pushes p ON p.id = c.push_id WHERE c.state IN `+pushOpen+` AND p.ts >= ? ORDER BY c.push_id, c.n`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PushRef
	for rows.Next() {
		var r PushRef
		if err := rows.Scan(&r.ID, &r.N); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, err = s.db.Exec(`UPDATE push_channels SET state=? WHERE state IN `+pushOpen, pushStopped)
	return out, err
}

// ChannelRecord sums up what the delivery log says about one channel.
type ChannelRecord struct {
	Key, Name, Type  string
	Sent, Failed     int64 // messages delivered, notifications given up
	LastOK, LastFail time.Time
	LastError        string
}

// ChannelRecords sums up the delivery log by channel.
func (s *Store) ChannelRecords() ([]ChannelRecord, error) {
	// In an aggregate with a single max(), SQLite takes the other columns from the row that has it.
	rows, err := s.db.Query(`SELECT a.key, a.name, a.type, a.sent, a.failed, a.ok, COALESCE(f.ts, 0), COALESCE(f.error, '') FROM
		(SELECT key, name, type, SUM(parts) sent, SUM(state='failed') failed, COALESCE(MAX(CASE WHEN state='ok' THEN ts END), 0) ok FROM push_channels GROUP BY key) a
		LEFT JOIN (SELECT key, MAX(ts) ts, error FROM push_channels WHERE state='failed' GROUP BY key) f ON f.key = a.key ORDER BY a.key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChannelRecord
	for rows.Next() {
		var c ChannelRecord
		var ok, fail int64
		if err := rows.Scan(&c.Key, &c.Name, &c.Type, &c.Sent, &c.Failed, &ok, &fail, &c.LastError); err != nil {
			return nil, err
		}
		if ok > 0 {
			c.LastOK = time.UnixMilli(ok)
		}
		if fail > 0 {
			c.LastFail = time.UnixMilli(fail)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PushQuery chooses notifications from the delivery log.
type PushQuery struct {
	From, To time.Time
	Text     string // every word must be in the notification or in one of its alerts
	Host     string
	Rule     string
	Channel  string // the name of a channel it went to
	State    string // ok: every channel has it; failed: one does not; sending: still under way. With Channel only that one counts.
	BeforeID int64
	ID       int64
	Limit    int
}

// PushStates are the values of PushQuery.State.
var PushStates = []string{"ok", "failed", "sending"}

// alertWords is the condition that an alert contains a word, for placeholders of one LIKE pattern each. The log lines
// are looked up by name, since the names of the other fields in the JSON would match as well.
const alertWords = `(a.rule LIKE ? ESCAPE '\' OR a.key LIKE ? ESCAPE '\' OR a.text LIKE ? ESCAPE '\' OR json_extract(a.data,'$.message') LIKE ? ESCAPE '\' OR json_extract(a.data,'$.samples') LIKE ? ESCAPE '\' OR json_extract(a.data,'$.details') LIKE ? ESCAPE '\')`

func repeat(p string, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = p
	}
	return out
}

// QueryPushes lists notifications, newest first.
func (s *Store) QueryPushes(ctx context.Context, q PushQuery) ([]Push, error) {
	where, args := []string{"1=1"}, []any{}
	add := func(c string, a ...any) { where = append(where, c); args = append(args, a...) }
	if !q.From.IsZero() {
		add("p.ts >= ?", q.From.UnixMilli())
	}
	if !q.To.IsZero() {
		add("p.ts < ?", q.To.UnixMilli())
	}
	if q.ID > 0 {
		add("p.id = ?", q.ID)
	}
	if q.BeforeID > 0 {
		add("p.id < ?", q.BeforeID)
	}
	if q.Host != "" {
		add("(p.host = ? OR p.addr = ?)", q.Host, q.Host)
	}
	if q.Rule != "" { // an incident brings alerts of several rules together
		add("(p.rule = ? OR EXISTS (SELECT 1 FROM alerts a WHERE a.push_id = p.id AND a.rule = ?))", q.Rule, q.Rule)
	}
	one, chArgs := "", []any{}
	if q.Channel != "" {
		one, chArgs = " AND c.name = ?", []any{q.Channel}
		add("EXISTS (SELECT 1 FROM push_channels c WHERE c.push_id = p.id"+one+")", chArgs...)
	}
	has := func(cond string) string {
		return "EXISTS (SELECT 1 FROM push_channels c WHERE c.push_id = p.id AND " + cond + one + ")"
	}
	any := "EXISTS (SELECT 1 FROM push_channels c WHERE c.push_id = p.id)"
	switch q.State {
	case "ok":
		add(has("c.state = 'ok'"), chArgs...)
		add("NOT "+has("c.state <> 'ok'"), chArgs...)
	case "failed": // or nobody was there to receive it
		add("("+has("c.state IN "+pushBad)+" OR NOT "+any+")", chArgs...)
	case "sending":
		add(has("c.state IN "+pushOpen), chArgs...)
	}
	for _, w := range strings.Fields(q.Text) {
		p := "%" + likeEscape(w) + "%"
		add(`(p.rule LIKE ? ESCAPE '\' OR p.host LIKE ? ESCAPE '\' OR p.addr LIKE ? ESCAPE '\' OR p.targets LIKE ? ESCAPE '\' OR p.merged LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM alerts a WHERE a.push_id = p.id AND `+alertWords+`))`, repeat(p, 11)...)
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,p.ts,p.group_key,p.rule,p.host,p.addr,p.severity,p.merged,p.recovered,p.alerts,p.hits,p.targets,json_array_length(p.parts),
		COALESCE(NULLIF(json_extract(p.parts,'$[0].message'),''), json_extract(p.parts,'$[0].text'), '')
		FROM pushes p WHERE `+strings.Join(where, " AND ")+` ORDER BY p.id DESC LIMIT ?`, append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, at := []Push{}, map[int64]int{}
	for rows.Next() {
		var p Push
		var ts int64
		var targets string
		if err := rows.Scan(&p.ID, &ts, &p.Group, &p.Rule, &p.Host, &p.Addr, &p.Severity, &p.Merged, &p.Recovered, &p.Alerts, &p.Hits, &targets, &p.Messages, &p.Line); err != nil {
			return nil, err
		}
		p.Time, p.Targets, p.Channels = time.UnixMilli(ts), []string{}, []PushChannel{}
		if targets != "" {
			p.Targets = strings.Split(targets, "\n")
		}
		p.TargetCount = len(p.Targets)
		at[p.ID] = len(out)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	return out, s.addPushChannels(ctx, out, at)
}

// addPushChannels fills in the channels of the notifications in ps, which at finds by number.
func (s *Store) addPushChannels(ctx context.Context, ps []Push, at map[int64]int) error {
	ids := make([]any, 0, len(ps))
	for _, p := range ps {
		ids = append(ids, p.ID)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT push_id,n,key,name,type,state,parts,tries,error,ts FROM push_channels WHERE push_id IN `+placeholders(1, len(ids))+` ORDER BY push_id, n`, ids...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, ts int64
		var c PushChannel
		if err := rows.Scan(&id, &c.N, &c.Key, &c.Name, &c.Type, &c.State, &c.Parts, &c.Tries, &c.Error, &ts); err != nil {
			return err
		}
		c.Time = time.UnixMilli(ts)
		ps[at[id]].Channels = append(ps[at[id]].Channels, c)
	}
	return rows.Err()
}

// PushParts returns the messages of a notification.
func (s *Store) PushParts(id int64) ([]rules.Alert, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT parts FROM pushes WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, err
	}
	var parts []rules.Alert
	if err := json.Unmarshal([]byte(raw), &parts); err != nil {
		return nil, fmt.Errorf("notification %d cannot be read: %w", id, err)
	}
	return parts, nil
}

// PushNames are the devices, rules and channels in the delivery log, to choose from.
type PushNames struct {
	Hosts    []string `json:"hosts"`
	Rules    []string `json:"rules"`
	Channels []string `json:"channels"`
}

// PushNames lists what the delivery log can be narrowed down to, at most 500 of a kind.
func (s *Store) PushNames(ctx context.Context) (PushNames, error) {
	var n PushNames
	for _, x := range []struct {
		dst   *[]string
		query string
	}{
		{&n.Hosts, `SELECT DISTINCT COALESCE(NULLIF(host,''), addr) v FROM pushes WHERE v <> '' ORDER BY v COLLATE NOCASE LIMIT 500`},
		{&n.Rules, `SELECT DISTINCT rule v FROM pushes WHERE v <> '' ORDER BY v COLLATE NOCASE LIMIT 500`},
		{&n.Channels, `SELECT DISTINCT name v FROM push_channels WHERE v <> '' ORDER BY v COLLATE NOCASE LIMIT 500`},
	} {
		*x.dst = []string{}
		rows, err := s.db.QueryContext(ctx, x.query)
		if err != nil {
			return n, err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return n, errors.Join(err, rows.Close())
			}
			*x.dst = append(*x.dst, v)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return n, err
		}
	}
	return n, nil
}

// purgePushesBefore deletes the notifications sent before cut (Unix milliseconds).
func (s *Store) purgePushesBefore(cut int64) {
	s.note("prune the delivery log", s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM push_channels WHERE push_id IN (SELECT id FROM pushes WHERE ts < ?)`, cut); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM pushes WHERE ts < ?`, cut)
		return err
	}))
}
