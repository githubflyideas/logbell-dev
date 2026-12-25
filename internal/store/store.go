// Package store stores logs and alerts in SQLite (data/logbell.db), with history queries by time, device, severity, event and keyword;
// it also keeps recent data and per-minute statistics in memory for the monitoring page to show live.
//
// Writes: logs go through a buffered queue and one goroutine writes them in batches (at most 5000 entries or 500 ms) in a transaction; write errors are counted, recorded and reported in the health check,
// never silently lost; when the queue is full Add drops and counts, without blocking parsing and alerting (the drop count is visible on the system page and /healthz). Alerts are few and write synchronously.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no CGO needed

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

const (
	recentSize = 2000
	alertSize  = 500
	batchMax   = 5000
	batchWait  = 500 * time.Millisecond
	queueCap   = 65536
	// queueBytes caps the write queue in bytes (estimated by syslog.Message.Size). When the disk cannot keep up, queued logs use at most this much memory
	// and further logs are dropped and counted. The count cap queueCap binds first for short logs, the byte cap for long ones.
	queueBytes = 128 << 20
)

// deleteStep is the rows deleted per step when cleaning expired data, avoiding long DB locks (shrunk in tests to cover the batched logic).
var deleteStep = 20000

// logSchema is the log body tables: old versions kept everything in the main DB; now each day has its own shard file with a copy (see shard.go).
const logSchema = `
CREATE TABLE IF NOT EXISTS logs (
	id       INTEGER PRIMARY KEY,
	ts       INTEGER NOT NULL, -- receive time, Unix milliseconds
	dev_ts   INTEGER,          -- time reported by the device
	source   TEXT NOT NULL,
	input    TEXT,
	host     TEXT,
	severity INTEGER NOT NULL,
	vendor   TEXT,
	module   TEXT,
	mnemonic TEXT,
	message  TEXT,
	raw      TEXT NOT NULL,
	fields   TEXT,             -- JSON
	events   TEXT,             -- ",port_down,bgp_down,", display only; filtering uses log_events
	known    INTEGER NOT NULL,
	matches  TEXT              -- JSON: []syslog.RuleMatch, the rules this line matched and the push outcome
);
CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS logs_host_ts ON logs(host, ts);
CREATE INDEX IF NOT EXISTS logs_source_ts ON logs(source, ts);
-- filtering by event uses this primary key instead of a LIKE scan of logs.events
CREATE TABLE IF NOT EXISTS log_events (
	event  TEXT NOT NULL,
	log_id INTEGER NOT NULL,
	PRIMARY KEY (event, log_id)
) WITHOUT ROWID;
-- purge deletes log_events by log_id range; the primary key is (event, log_id), so without this index every purge scans the table.
-- The schema runs on every Open, so existing databases gain the index.
CREATE INDEX IF NOT EXISTS log_events_log_id ON log_events(log_id);
-- full-text keyword search: the trigram tokenizer matches any substring; the original text is not stored (content='') and rows can be deleted by rowid
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(raw, content='', contentless_delete=1, tokenize='trigram');
`

const schema = logSchema + `
CREATE TABLE IF NOT EXISTS alerts (
	id       INTEGER PRIMARY KEY,
	ts       INTEGER NOT NULL,
	rule     TEXT,
	key      TEXT,
	host     TEXT,
	addr     TEXT,
	severity TEXT,
	text     TEXT,
	merged   TEXT,
	data     TEXT NOT NULL,     -- full alert JSON
	push_id  INTEGER            -- the notification it went out with, see pushes; NULL when none did
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
`

// Store is the log and alert store.
type Store struct {
	db        *sql.DB // main DB: alerts, settings data, and logs left by old versions
	retention int

	shDir  string // shard directory <data>/logs
	shMu   sync.RWMutex
	incMu  sync.Mutex // serializes incident/ack write transactions to prevent SQLITE_BUSY under concurrent bursts
	shards []*shard   // old logs (main DB) first, then ascending by date
	nextID int64      // most recently allocated log id; modified only by the writer goroutine (initialized at Open)

	q      chan queued
	qbytes *syslog.Budget // bytes of logs in the queue, see queueBytes
	flushc chan chan struct{}
	done   chan struct{}
	qmu    sync.RWMutex // guards closed: after close Add no longer enqueues
	closed bool

	written  atomic.Int64
	dropped  atomic.Int64 // entries dropped when writing cannot keep up and the queue is full
	dropT    atomic.Int64 // time of the most recent drop (Unix seconds)
	errCount atomic.Int64
	errMu    sync.Mutex
	lastErr  error
	lastErrT time.Time

	faultMu sync.RWMutex
	faults  map[string]map[int64]bool // what is down, see syslog.Message.Down, to the active incidents that wait for its return

	healthMu        sync.Mutex
	flushMu         sync.Mutex // serializes flushHealth, see there
	pendingMatches  map[string]*pendingMatch
	lastHealthFlush time.Time

	mu      sync.Mutex
	recent  []syslog.Message // ring buffer
	pos     int
	alerts  []rules.Alert
	buckets map[int64]*Bucket // one bucket per minute, 60 minutes kept
	any     atomic.Bool       // a log has been received (including before restart); see Stats.Any
	subs    map[chan syslog.Message]struct{}
}

type Bucket struct {
	Total   int            `json:"total"`
	ByLevel map[string]int `json:"by_level"`
	ByHost  map[string]int `json:"by_host"`
}

// Retention is the database retention in days; 0 means no cleanup.
func (s *Store) Retention() int { return s.retention }

// Open opens (or creates) the database. retentionDays <= 0 means no cleanup.
func Open(dir string, retentionDays int) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // the directory itself is owner-only, so WAL and other temp files are protected with it
		return nil, err
	}
	path := filepath.Join(dir, "logbell.db")
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(ON)&_pragma=cache_size(-16384)&_pragma=temp_store(MEMORY)&_pragma=wal_autocheckpoint(4000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// The main DB now mostly holds alerts and settings (logs live in shards). The page cache is per connection: 64 MB x 4 connections was 256 MB at worst;
	// now 16 MB, and connections idle for two minutes are closed, releasing their cache.
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(2 * time.Minute)
	if _, err := db.Exec(schema + healthSchema + silenceSchema + handlingSchema + incidentSchema + pushSchema); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot initialize the database: %w", err), db.Close())
	}
	// Backfill columns added after the tables first shipped; on a fresh database the
	// CREATE TABLE above already has them and the ALTER is a duplicate-column no-op.
	for _, stmt := range append([]string{
		`ALTER TABLE alert_acks ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE logs ADD COLUMN matches TEXT`,
		`ALTER TABLE alerts ADD COLUMN push_id INTEGER`,
	}, incidentColumns...) {
		if err := addColumn(db, stmt); err != nil {
			return nil, errors.Join(fmt.Errorf("cannot migrate the database: %w", err), db.Close())
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS alerts_push ON alerts(push_id) WHERE push_id IS NOT NULL`); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot index the delivery log: %w", err), db.Close())
	}
	// FTS5 merges every 4 segments by default, and under continuous writes merging dominates the cost; relaxing to 16 segments before merging
	// clearly raises write throughput, while queries scan at most a dozen-odd extra segments. Set on every Open, so old DBs benefit too.
	if _, err := db.Exec(`INSERT INTO logs_fts(logs_fts, rank) VALUES('automerge', 16)`); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot set the full-text index merge policy: %w", err), db.Close())
	}
	if err := chmodOwnerOnly(path); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	s := &Store{db: db, retention: retentionDays, q: make(chan queued, queueCap), qbytes: syslog.NewBudget(queueBytes), flushc: make(chan chan struct{}), done: make(chan struct{}),
		buckets: map[int64]*Bucket{}, subs: map[chan syslog.Message]struct{}{}}
	if err := s.loadAlerts(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := s.loadFaults(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := migrate(db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := s.loadShards(dir); err != nil {
		return nil, errors.Join(err, s.closeShards(), db.Close())
	}
	if err := s.warmBuckets(time.Now()); err != nil {
		return nil, errors.Join(err, s.closeShards(), db.Close())
	}
	go s.writer()
	return s, nil
}

// fail records one write error: counts it, saves the latest error, logs at most once a minute.
func (s *Store) fail(what string, err error) {
	s.errCount.Add(1)
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if time.Since(s.lastErrT) > time.Minute {
		log.Printf("Critical: %s failed: %v (%d times so far)", what, err, s.errCount.Load())
	}
	s.lastErr, s.lastErrT = err, time.Now()
}

// chmodOwnerOnly makes a database and its WAL/SHM files owner-only. The
// WAL and SHM files appear only after the first write, so a missing one is
// not an error.
func chmodOwnerOnly(path string) error {
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// note records err through fail when it is not nil. Used for the
// bookkeeping writes (rule health, silence state, cleanup) whose caller has
// no error to return: the failure still reaches Health, /readyz and the log.
func (s *Store) note(what string, err error) {
	if err != nil {
		s.fail(what, err)
	}
}

// execNote runs a bookkeeping statement and records a failure through note.
func (s *Store) execNote(what, query string, args ...any) {
	_, err := s.db.Exec(query, args...)
	s.note(what, err)
}

// scanNote reads one optional row: no row leaves dst untouched; any other
// error is recorded through note.
func (s *Store) scanNote(what string, row *sql.Row, dst ...any) {
	if err := row.Scan(dst...); err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.note(what, err)
	}
}

// Health returns the write state: ok is false when a write error occurred within the last minute.
func (s *Store) Health() (ok bool, detail string) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	detail = fmt.Sprintf("%d written, %d write errors, %d dropped because disk writes are too slow, %d queued", s.written.Load(), s.errCount.Load(), s.dropped.Load(), len(s.q))
	if s.lastErr != nil && time.Since(s.lastErrT) < time.Minute {
		return false, detail + ", latest error: " + s.lastErr.Error()
	}
	if t := s.dropT.Load(); t > 0 && time.Since(time.Unix(t, 0)) < time.Minute {
		return false, detail + ", logs were dropped in the last minute because disk writes are too slow"
	}
	return true, detail
}

// Add takes one log: updates in-memory statistics, pushes to live subscribers, and queues it for the DB. Concurrency-safe.
func (s *Store) Add(m syslog.Message) {
	s.mu.Lock()
	if len(s.recent) < recentSize {
		s.recent = append(s.recent, m)
	} else {
		s.recent[s.pos] = m
		s.pos = (s.pos + 1) % recentSize
	}
	min := m.Received.Unix() / 60
	b := s.buckets[min]
	if b == nil {
		b = &Bucket{ByLevel: map[string]int{}, ByHost: map[string]int{}}
		s.buckets[min] = b
		for k := range s.buckets {
			if k < min-60 {
				delete(s.buckets, k)
			}
		}
	}
	b.Total++
	b.ByLevel[m.Level]++
	h := m.Host
	if h == "" {
		h = m.Source
	}
	b.ByHost[h]++
	s.any.Store(true)
	for c := range s.subs {
		select {
		case c <- m:
		default: // slow pages are skipped directly, never blocking reception
		}
	}
	s.mu.Unlock()
	s.qmu.RLock()
	defer s.qmu.RUnlock()
	if s.closed {
		s.fail("write logs", errors.New("the store is closed"))
		return
	}
	// When the queue is full (disk cannot keep up) it drops and counts without blocking: the caller is the parse goroutine, and blocking would stall rules and alerts with it.
	// Alerts matter more than history records; the dropped count shows on the system page and /healthz.
	cost := m.Size()
	if s.qbytes.Take(cost, false) {
		select {
		case s.q <- queued{m, cost}:
			return
		default:
			s.qbytes.Give(cost)
		}
	}
	s.dropped.Add(1)
	s.dropT.Store(time.Now().Unix())
}

// queued is one write-queue item: the log and its size computed at enqueue (returned with the same number, so the account never drifts).
type queued struct {
	m    syslog.Message
	cost int64
}

// Dropped returns the number of logs dropped because writing could not keep up.
func (s *Store) Dropped() int64 { return s.dropped.Load() }

// WriteErrors returns the number of failed database writes since startup.
func (s *Store) WriteErrors() int64 { return s.errCount.Load() }

// Written returns the number of logs committed to disk.
func (s *Store) Written() int64 { return s.written.Load() }

// Pending returns the number queued awaiting write (excluding the batch the writer is currently assembling).
func (s *Store) Pending() int { return len(s.q) }

// addColumn runs one ALTER TABLE ... ADD COLUMN migration, treating an
// already-existing column as success; any other failure is returned.
func addColumn(db *sql.DB, stmt string) error {
	if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

// migrate backfills events that old versions stored only in logs.events into log_events (once only).
func migrate(db *sql.DB) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v >= 1 {
		return nil
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO log_events(event, log_id)
		SELECT j.value, l.id FROM logs l, json_each('["' || replace(substr(l.events, 2, length(l.events) - 2), ',', '","') || '"]') j
		WHERE length(l.events) > 2`)
	if err != nil {
		return fmt.Errorf("cannot migrate the event index: %w", err)
	}
	_, err = db.Exec(`PRAGMA user_version = 1`)
	return err
}

func (s *Store) writer() {
	defer close(s.done)
	t := time.NewTicker(batchWait)
	defer t.Stop()
	last := time.Now()
	batch := make([]syslog.Message, 0, batchMax)
	var batchBytes int64 // bytes held by this batch: returned to qbytes only after writing, so the cap covers both the queue and the batch in hand
	flush := func() {
		defer func() { s.qbytes.Give(batchBytes); batchBytes = 0 }()
		if len(batch) > 0 {
			// Each shard already retried internally; the day that ultimately failed counts as dropped, keeping "written + dropped = received" always balanced, never silently short.
			w, d, _ := s.insert(batch) // insert records each failed day through fail and counts it as dropped
			s.written.Add(int64(w))
			s.dropped.Add(int64(d))
			batch = batch[:0]
		}
	}
	for {
		select {
		case e, ok := <-s.q:
			if !ok {
				flush()
				return
			}
			batchBytes += e.cost
			if batch = append(batch, e.m); len(batch) >= batchMax {
				flush()
			}
		case reply := <-s.flushc: // first collect everything queued at this moment, then write to the DB
			for n := len(s.q); n > 0; n-- {
				if e, ok := <-s.q; ok {
					batchBytes += e.cost
					batch = append(batch, e.m)
				}
			}
			flush()
			close(reply)
		case now := <-t.C:
			flush()
			s.maybeFlushHealth(now)
			if now.Sub(last) > time.Hour {
				last = now
				s.purge(now)
			}
		}
	}
}

// insert writes a whole batch in one transaction with multi-row inserts: logs in chunked multi-row INSERT ... RETURNING id,
// full-text index and event table likewise chunked multi-row. With per-row Exec, 2-3 driver round trips per entry were the main cost;
// multi-row cuts round trips to about a hundredth. Order matches enqueue order; ids return in insertion order.
// Any chunk failing rolls back the whole batch; the writer retries or counts the whole batch dropped, and the accounts do not change.
const (
	logChunk   = 200 // 200 rows x 16 columns = 3200 parameters, far below the SQLite limit
	ftsChunk   = 500
	eventChunk = 500
)

func placeholders(rows, cols int) string {
	one := "(" + strings.TrimSuffix(strings.Repeat("?,", cols), ",") + ")"
	return strings.TrimSuffix(strings.Repeat(one+",", rows), ",")
}

// insert groups a batch of logs by UTC receive date, each group written in one transaction in its shard.
// Each group retries and accounts separately: one day's DB failing drops only that group, other days are unaffected, and "written + dropped = received" still balances.
func (s *Store) insert(ms []syslog.Message) (written, dropped int, err error) {
	groups := map[string][]syslog.Message{}
	var days []string
	for _, m := range ms {
		d := dayOf(m.Received.UnixMilli())
		if _, ok := groups[d]; !ok {
			days = append(days, d)
		}
		groups[d] = append(groups[d], m)
	}
	sort.Strings(days)
	for _, d := range days {
		g := groups[d]
		var gerr error
		for attempt := 0; attempt < 4; attempt++ {
			if gerr = s.insertDay(d, g); gerr == nil {
				break
			}
			if !strings.Contains(gerr.Error(), "locked") && !strings.Contains(gerr.Error(), "busy") {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
		}
		if gerr != nil {
			dropped += len(g)
			s.dropT.Store(time.Now().Unix())
			s.fail(fmt.Sprintf("write %[2]d logs to %[1]s", d, len(g)), gerr)
			err = gerr
			continue
		}
		written += len(g)
	}
	return written, dropped, err
}

// insertDay writes one day's batch in a single transaction with multi-row inserts: logs in chunked multi-row INSERT, ids allocated in order from s.nextID,
// full-text index and event table likewise chunked multi-row. With per-row Exec, 2-3 driver round trips per entry were the main cost; multi-row cuts them to about a hundredth.
// Any chunk failing rolls back the whole transaction without advancing ids; a retry reuses the same ids.
func (s *Store) insertDay(day string, ms []syslog.Message) error {
	sh, err := s.shardForDay(day)
	if err != nil {
		return err
	}
	tx, err := sh.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	first := s.nextID + 1
	ids := make([]int64, len(ms))
	for i := range ids {
		ids[i] = first + int64(i)
	}
	for lo := 0; lo < len(ms); lo += logChunk {
		hi := min(lo+logChunk, len(ms))
		args := make([]any, 0, (hi-lo)*16)
		for i, m := range ms[lo:hi] {
			var fields []byte
			if len(m.Fields) > 0 {
				fields, _ = json.Marshal(m.Fields) // map[string]string always marshals
			}
			var matches []byte
			if len(m.Matches) > 0 {
				matches, _ = json.Marshal(m.Matches) // plain struct slice always marshals
			}
			ev := ""
			if len(m.Events) > 0 {
				ev = "," + strings.Join(m.Events, ",") + ","
			}
			args = append(args, ids[lo+i], m.Received.UnixMilli(), m.Time.UnixMilli(), m.Source, m.Input, m.Host, m.Severity, m.Vendor, m.Module,
				m.Mnemonic, m.Message, m.Raw, string(fields), ev, m.Known, string(matches))
		}
		if _, err := tx.Exec(`INSERT INTO logs(id,ts,dev_ts,source,input,host,severity,vendor,module,mnemonic,message,raw,fields,events,known,matches) VALUES`+
			placeholders(hi-lo, 16), args...); err != nil {
			return err
		}
	}
	for lo := 0; lo < len(ms); lo += ftsChunk {
		hi := min(lo+ftsChunk, len(ms))
		args := make([]any, 0, (hi-lo)*2)
		for i := lo; i < hi; i++ {
			args = append(args, ids[i], ms[i].Raw)
		}
		if _, err := tx.Exec(`INSERT INTO logs_fts(rowid, raw) VALUES`+placeholders(hi-lo, 2), args...); err != nil {
			return err
		}
	}
	type evRow struct {
		event string
		id    int64
	}
	var evs []evRow
	for i, m := range ms {
		for _, e := range m.Events {
			evs = append(evs, evRow{e, ids[i]})
		}
	}
	for lo := 0; lo < len(evs); lo += eventChunk {
		hi := min(lo+eventChunk, len(evs))
		args := make([]any, 0, (hi-lo)*2)
		for _, r := range evs[lo:hi] {
			args = append(args, r.event, r.id)
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO log_events(event, log_id) VALUES`+placeholders(hi-lo, 2), args...); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.nextID = ids[len(ids)-1]
	minTS, maxTS := ms[0].Received.UnixMilli(), ms[0].Received.UnixMilli()
	for _, m := range ms {
		t := m.Received.UnixMilli()
		minTS, maxTS = min(minTS, t), max(maxTS, t)
	}
	s.noteRange(sh, ids[0], ids[len(ids)-1], minTS, maxTS)
	return nil
}

// purge deletes logs and alerts beyond the retention days. Log IDs increase in receive order, so deletion is batched by ID, one transaction per batch,
// never locking the DB for long; the full-text index is deleted over the same ID ranges.
func (s *Store) purge(now time.Time) {
	if s.retention <= 0 {
		return
	}
	s.purgeBefore(now.AddDate(0, 0, -s.retention).UnixMilli())
}

// PurgeOldestDay deletes the earliest day of logs and alerts in the DB, returning what was deleted (a date, or "the week from some date"); with only today left it deletes nothing.
// Called when the disk is nearly full and the file archive has nothing left to delete. Shards are one file per week: if the earliest week is wholly past, delete the whole file and free disk at once;
// if the earliest week contains today, delete only its earliest day's rows (pages are reused by new logs; the file does not shrink but stops growing).
// Logs old versions left in the main DB are deleted by calendar day in the loc timezone.
func (s *Store) PurgeOldestDay(now time.Time, loc *time.Location) (string, error) {
	return s.PurgeOldestDayIf(now, loc, nil)
}

// PurgeOldestDayIf skips cleanup unless the selected shard directory
// passes the supplied disk check. A nil check preserves manual cleanup.
func (s *Store) PurgeOldestDayIf(now time.Time, loc *time.Location, check func(string) bool) (string, error) {
	todayStart, _ := dayBounds(now.UTC().Format("2006-01-02"))
	s.shMu.RLock()
	var oldest *shard
	if len(s.shards) > 0 {
		oldest = s.shards[0]
	}
	s.shMu.RUnlock()
	if oldest == nil || (check != nil && !check(filepath.Dir(oldest.path))) {
		return "", nil
	}
	if oldest.day != "" {
		_, end := dayBounds(oldest.day)
		if end <= todayStart { // the whole week is before today
			s.purgeBefore(end)
			return oldest.day + " (week starting)", nil
		}
		// the earliest week is the current week: delete only its earliest UTC day
		var minTS sql.NullInt64
		if err := oldest.db.QueryRow(`SELECT MIN(ts) FROM logs`).Scan(&minTS); err != nil || !minTS.Valid {
			return "", err
		}
		d0 := time.UnixMilli(minTS.Int64).UTC()
		dayEnd := time.Date(d0.Year(), d0.Month(), d0.Day()+1, 0, 0, 0, 0, time.UTC).UnixMilli()
		if dayEnd > todayStart {
			return "", nil // the earliest is today
		}
		if err := s.purgeShardRows(oldest, dayEnd); err != nil {
			return "", err
		}
		return d0.Format("2006-01-02"), nil
	}
	var min sql.NullInt64
	if err := s.db.QueryRow(`SELECT MIN(ts) FROM logs`).Scan(&min); err != nil || !min.Valid {
		return "", err
	}
	first := time.UnixMilli(min.Int64).In(loc)
	y, m, d := first.Date()
	end := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
	ny, nm, nd := now.In(loc).Date()
	if !end.Before(time.Date(ny, nm, nd, 0, 0, 0, 0, loc).Add(time.Second)) {
		return "", nil // the earliest is today
	}
	s.purgeBefore(end.UnixMilli())
	return first.Format("2006-01-02"), nil
}

// purgeBefore deletes logs and alerts received before cut (Unix milliseconds): fully expired shard days delete the file directly;
// old logs in the main DB are deleted batched by id, one transaction per batch, never locking the DB for long.
func (s *Store) purgeBefore(cut int64) {
	s.purgeIncidentsBefore(cut)
	s.dropShardsBefore(cut)
	// The week straddling the cutoff (at most one file): delete its pre-cut rows in batches, keeping retention exact instead of holding up to 6 extra days.
	for _, sh := range s.shardsFor(0, cut, 0) {
		if sh.day != "" {
			s.note("prune expired logs "+sh.day, s.purgeShardRows(sh, cut))
		}
	}
	for {
		var max sql.NullInt64
		err := s.db.QueryRow(`SELECT MAX(id) FROM (SELECT id FROM logs WHERE ts < ? ORDER BY id LIMIT ?)`, cut, deleteStep).Scan(&max)
		if err == nil && max.Valid {
			err = s.deleteUpTo(max.Int64)
		}
		if err != nil {
			s.fail("prune expired logs", err)
			return
		}
		if !max.Valid {
			break
		}
	}
	s.refreshLegacy()
	if _, err := s.db.Exec(`DELETE FROM alerts WHERE ts < ?`, cut); err != nil {
		s.fail("prune expired alerts", err)
	}
	s.purgePushesBefore(cut)
}

// refreshLegacy re-reads the old-log range in the main DB; once emptied it leaves the shard list.
func (s *Store) refreshLegacy() {
	s.shMu.Lock()
	defer s.shMu.Unlock()
	if len(s.shards) == 0 || s.shards[0].day != "" {
		return
	}
	lg := s.shards[0]
	if err := lg.stats(); err != nil {
		s.fail("read the range of old logs", err)
		return
	}
	if lg.maxID == 0 {
		s.shards = s.shards[1:]
	}
}

func (s *Store) deleteUpTo(id int64) error { return deleteUpToDB(s.db, id) }

// purgeShardRows deletes, in batches, rows in one shard received before cut, and updates its id/time range.
func (s *Store) purgeShardRows(sh *shard, cut int64) error {
	for {
		var max sql.NullInt64
		if err := sh.db.QueryRow(`SELECT MAX(id) FROM (SELECT id FROM logs WHERE ts < ? ORDER BY id LIMIT ?)`, cut, deleteStep).Scan(&max); err != nil {
			s.fail("prune expired logs", err)
			return err
		}
		if !max.Valid {
			break
		}
		if err := deleteUpToDB(sh.db, max.Int64); err != nil {
			s.fail("prune expired logs", err)
			return err
		}
	}
	s.shMu.Lock()
	defer s.shMu.Unlock()
	return sh.stats()
}

func deleteUpToDB(db *sql.DB, id int64) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM logs WHERE id <= ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM logs_fts WHERE rowid <= ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM log_events WHERE log_id <= ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Flush writes logs received up to this moment to the database, then returns.
func (s *Store) Flush() {
	s.flushHealth()
	s.flushQueue()
}

// flushQueue writes queued logs to the database without flushing rule-health
// statistics; a no-op once the store is closed.
func (s *Store) flushQueue() {
	reply := make(chan struct{})
	select {
	case s.flushc <- reply:
		<-reply
	case <-s.done:
	}
}

// AddAlert saves an alert and returns its number; on failure it records a write error and returns 0.
func (s *Store) AddAlert(a rules.Alert) int64 {
	s.mu.Lock()
	s.alerts = append(s.alerts, a)
	if len(s.alerts) > alertSize {
		s.alerts = s.alerts[len(s.alerts)-alertSize:]
	}
	s.mu.Unlock()
	var id int64
	b, err := json.Marshal(a)
	if err == nil {
		var res sql.Result
		if res, err = s.db.Exec(`INSERT INTO alerts(ts,rule,key,host,addr,severity,text,merged,data) VALUES(?,?,?,?,?,?,?,?,?)`,
			a.Time.UnixMilli(), a.Rule, a.Key, a.Host, a.Addr, a.Severity, firstNonEmpty(a.Text, a.Message), a.Merged, string(b)); err == nil {
			id, err = res.LastInsertId()
		}
	}
	if err != nil {
		s.fail("write alert", err)
	}
	s.recordAlertHealth(a)
	return id
}

func (s *Store) loadAlerts() error {
	rows, err := s.db.Query(`SELECT data FROM (SELECT id, data FROM alerts ORDER BY id DESC LIMIT ?) ORDER BY id`, alertSize)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var a rules.Alert
		if err := rows.Scan(&d); err != nil {
			return err
		}
		if json.Unmarshal([]byte(d), &a) == nil {
			s.alerts = append(s.alerts, a)
		}
	}
	return rows.Err()
}

// Alerts returns recent alerts (in memory, newest first), with current ack state added.
func (s *Store) Alerts() []rules.Alert {
	s.mu.Lock()
	out := make([]rules.Alert, len(s.alerts))
	for i, a := range s.alerts {
		out[len(out)-1-i] = a
	}
	s.mu.Unlock()
	s.overlayAcks(out, time.Now())
	s.overlayRecoveries(out)
	return out
}

// Recent returns recent logs in memory (newest first), filterable by keyword, maximum severity and device.
func (s *Store) Recent(q string, maxSev int, host string, limit int) []syslog.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	q = strings.ToLower(q)
	out := []syslog.Message{}
	n := len(s.recent)
	for i := 0; i < n && len(out) < limit; i++ {
		m := s.recent[(s.pos-1-i+2*n)%n]
		if m.Severity > maxSev || (host != "" && m.Host != host && m.Source != host) ||
			(q != "" && !strings.Contains(strings.ToLower(m.Raw), q)) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// LogQuery is the history log query condition; zero values mean unrestricted.
type LogQuery struct {
	From, To time.Time
	Text     string // keyword contained in the original text (case-insensitive)
	Host     string // device name or source IP
	MaxSev   int    // only severity <= MaxSev (0-7); -1 means unrestricted
	Event    string // event ID
	Rule     string // only logs whose recorded matches include this rule name
	BeforeID int64  // paging: only return IDs below it
	Limit    int
}

// LogRow is one log in a query result.
type LogRow struct {
	ID int64 `json:"id"`
	syslog.Message
}

// QueryLogs queries history logs by condition, newest first.
func (s *Store) QueryLogs(ctx context.Context, q LogQuery) ([]LogRow, error) {
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 200
	}
	// A latest-first query (no paging cursor, no end time) flushes the write queue
	// first, so a log that just fired an alert is findable instead of hiding in the
	// writer's batching window. Queue only, not rule-health, so polling the log
	// page does not write on every query.
	if q.BeforeID == 0 && q.To.IsZero() && ctx.Err() == nil {
		s.flushQueue()
	}
	var from, to int64
	if !q.From.IsZero() {
		from = q.From.UnixMilli()
	}
	if !q.To.IsZero() {
		to = q.To.UnixMilli()
	}
	// The first way of searching that finds anything decides, for all files and all pages. Deciding for each
	// file or page anew mixed exact hits with loose ones, and an exact search went on with loose hits at its end.
	for _, search := range searches(q.Text) {
		out, err := s.queryShards(ctx, q, from, to, search)
		if err != nil || len(out) > 0 {
			return out, err
		}
		if q.BeforeID > 0 {
			first := q
			first.BeforeID, first.Limit = 0, 1
			if hits, err := s.queryShards(ctx, first, from, to, search); err != nil || len(hits) > 0 {
				return []LogRow{}, err // this was the end of the list
			}
		}
	}
	return []LogRow{}, nil
}

type shardSearch func(context.Context, *sql.DB, LogQuery) ([]LogRow, error)

// searches lists the ways to look for a text, strictest first.
func searches(text string) []shardSearch {
	exact := func(ctx context.Context, db *sql.DB, q LogQuery) ([]LogRow, error) {
		return queryShardMode(ctx, db, q, false)
	}
	toks := strings.Fields(text)
	if len(toks) == 0 || hasLiteralFTSOp(toks) {
		return []shardSearch{exact}
	}
	out := []shardSearch{exact}
	if len(toks) > 1 {
		// "bgp down" should find "%BGP-5-ADJCHANGE: neighbor ... Down" even though the words are not adjacent in the raw line.
		out = append(out, func(ctx context.Context, db *sql.DB, q LogQuery) ([]LogRow, error) {
			return queryShardMode(ctx, db, q, true)
		})
	}
	// The words may only exist in the matched rule's name or keywords (e.g. searching a Chinese rule name), recorded in logs.matches.
	return append(out, func(ctx context.Context, db *sql.DB, q LogQuery) ([]LogRow, error) {
		return queryShardByMatches(ctx, db, q, strings.TrimSpace(q.Text))
	})
}

func (s *Store) queryShards(ctx context.Context, q LogQuery, from, to int64, search shardSearch) ([]LogRow, error) {
	out := []LogRow{}
	// Shards by descending maxID; stop once Limit entries are gathered and later shards all have ids below the Limit-th entry (usually only today's file is queried).
	for _, sh := range s.shardsFor(from, to, q.BeforeID) {
		if len(out) >= q.Limit && s.shardMaxID(sh) <= out[q.Limit-1].ID {
			break
		}
		rows, err := search(ctx, sh.db, q)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].ID > out[j].ID })
		if len(out) > q.Limit {
			out = out[:q.Limit]
		}
	}
	return out, nil
}

// hasLiteralFTSOp reports whether any token is a literal FTS5 operator; such a
// search is taken as written and never reinterpreted by the fallbacks below.
func hasLiteralFTSOp(toks []string) bool {
	for _, tok := range toks {
		if tok == "OR" || tok == "AND" || tok == "NOT" {
			return true
		}
	}
	return false
}

// queryShardMode queries one DB by condition, newest first. The text is one phrase; with multiToken set, each
// whitespace-separated token must match somewhere in the raw line (AND).
func queryShardMode(ctx context.Context, db *sql.DB, q LogQuery, multiToken bool) ([]LogRow, error) {
	where, args := []string{"1=1"}, []any{}
	add := func(c string, a ...any) { where = append(where, c); args = append(args, a...) }
	if !q.From.IsZero() {
		add("l.ts >= ?", q.From.UnixMilli())
	}
	if !q.To.IsZero() {
		add("l.ts < ?", q.To.UnixMilli())
	}
	if q.Host != "" {
		add("(l.host = ? OR l.source = ?)", q.Host, q.Host)
	}
	if q.MaxSev >= 0 && q.MaxSev < 7 {
		add("l.severity <= ?", q.MaxSev)
	}
	if q.Event != "" {
		add("e.event = ?", q.Event)
	}
	if q.Rule != "" {
		add(ruleMatchCond, q.Rule)
	}
	if q.BeforeID > 0 {
		add("l.id < ?", q.BeforeID)
	}
	from, order := "logs l", "l.id"
	if q.Event != "" {
		// JOIN rather than an IN subquery: scan backwards by the log_events primary key (event, log_id) and stop at limit;
		// the IN form first materializes every log_id of the event (measured three orders of magnitude slower at 500k rows).
		from, order = "log_events e JOIN logs l ON l.id = e.log_id", "e.log_id"
	}
	if t := strings.TrimSpace(q.Text); t != "" {
		if multiToken {
			var ftsTerms, shortTerms []string
			for _, tok := range strings.Fields(t) {
				if len([]rune(tok)) >= 3 { // the trigram index needs at least 3 characters
					ftsTerms = append(ftsTerms, `"`+strings.ReplaceAll(tok, `"`, `""`)+`"`)
				} else {
					shortTerms = append(shortTerms, tok)
				}
			}
			if len(ftsTerms) > 0 {
				from, order = "logs_fts f JOIN logs l ON l.id = f.rowid", "f.rowid"
				if q.Event != "" {
					from += " JOIN log_events e ON e.log_id = l.id"
				}
				add("f.raw MATCH ?", strings.Join(ftsTerms, " AND "))
			} else if q.From.IsZero() {
				// No token can use the index, so compare row by row; with no start time
				// given, restrict to the last 24 hours to avoid scanning the whole DB.
				add("l.ts >= ?", time.Now().Add(-24*time.Hour).UnixMilli())
			}
			for _, st := range shortTerms {
				add(`l.raw LIKE ? ESCAPE '\'`, "%"+likeEscape(st)+"%")
			}
		} else if len([]rune(t)) >= 3 { // the trigram index needs at least 3 characters
			// take in descending order of the full-text index's own rowid, stopping at limit, without sorting all hits first
			from, order = "logs_fts f JOIN logs l ON l.id = f.rowid", "f.rowid"
			if q.Event != "" {
				from += " JOIN log_events e ON e.log_id = l.id"
			}
			add("f.raw MATCH ?", `"`+strings.ReplaceAll(t, `"`, `""`)+`"`)
		} else {
			// 1-2 characters cannot use the trigram index, so compare row by row; with no start time given, restrict to the last 24 hours to avoid scanning the whole DB
			if q.From.IsZero() {
				add("l.ts >= ?", time.Now().Add(-24*time.Hour).UnixMilli())
			}
			add(`l.raw LIKE ? ESCAPE '\'`, "%"+likeEscape(t)+"%")
		}
	}
	return scanLogRows(ctx, db, from, where, order, args, q.Limit)
}

// ruleMatchCond matches logs whose recorded matches contain a rule with exactly
// this name. logs.matches is a JSON array of syslog.RuleMatch, so comparing the
// decoded "rule" field avoids substring hits (e.g. "Port" matching "Port down")
// and treats LIKE wildcards, quotes and backslashes in the name literally.
// Rows without matches (NULL or ”) or with damaged JSON never match.
const ruleMatchCond = `EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(l.matches) AND json_type(l.matches) = 'array' THEN l.matches ELSE '[]' END) j
	WHERE json_extract(j.value, '$.rule') = ?)`

// queryShardByMatches searches the recorded rule matches (rule name, keywords,
// push outcome) instead of the raw line; every token must appear in matches.
// With no start time given it is restricted to the last 24 hours, like the
// other row-by-row searches, to avoid scanning the whole DB.
func queryShardByMatches(ctx context.Context, db *sql.DB, q LogQuery, t string) ([]LogRow, error) {
	where, args := []string{"l.matches IS NOT NULL AND l.matches <> ''"}, []any{}
	add := func(c string, a ...any) { where = append(where, c); args = append(args, a...) }
	if !q.From.IsZero() {
		add("l.ts >= ?", q.From.UnixMilli())
	} else {
		add("l.ts >= ?", time.Now().Add(-24*time.Hour).UnixMilli())
	}
	if !q.To.IsZero() {
		add("l.ts < ?", q.To.UnixMilli())
	}
	if q.Host != "" {
		add("(l.host = ? OR l.source = ?)", q.Host, q.Host)
	}
	if q.MaxSev >= 0 && q.MaxSev < 7 {
		add("l.severity <= ?", q.MaxSev)
	}
	if q.Rule != "" {
		add(ruleMatchCond, q.Rule)
	}
	if q.BeforeID > 0 {
		add("l.id < ?", q.BeforeID)
	}
	from, order := "logs l", "l.id"
	if q.Event != "" {
		from, order = "log_events e JOIN logs l ON l.id = e.log_id", "e.log_id"
		add("e.event = ?", q.Event)
	}
	for _, tok := range strings.Fields(t) {
		add(`l.matches LIKE ? ESCAPE '\'`, "%"+likeEscape(tok)+"%")
	}
	return scanLogRows(ctx, db, from, where, order, args, q.Limit)
}

// scanLogRows runs one assembled log query and scans the rows, newest first.
func scanLogRows(ctx context.Context, db *sql.DB, from string, where []string, order string, args []any, limit int) ([]LogRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT l.id,l.ts,l.dev_ts,l.source,l.input,l.host,l.severity,l.vendor,l.module,l.mnemonic,l.message,l.raw,l.fields,l.events,l.known,COALESCE(l.matches,'')
		FROM `+from+` WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+` DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRow{}
	for rows.Next() {
		var r LogRow
		var ts, dts int64
		var fields, events, matches string
		if err := rows.Scan(&r.ID, &ts, &dts, &r.Source, &r.Input, &r.Host, &r.Severity, &r.Vendor, &r.Module, &r.Mnemonic,
			&r.Message.Message, &r.Raw, &fields, &events, &r.Known, &matches); err != nil {
			return nil, err
		}
		r.Received, r.Time = time.UnixMilli(ts), time.UnixMilli(dts)
		if r.Severity >= 0 && r.Severity < len(syslog.Severity) {
			r.Level = syslog.Severity[r.Severity]
		}
		if fields != "" {
			_ = json.Unmarshal([]byte(fields), &r.Fields) // written by json.Marshal; a damaged value loses only the parsed fields, never the raw line
		}
		if e := strings.Trim(events, ","); e != "" {
			r.Events = strings.Split(e, ",")
		}
		if matches != "" {
			_ = json.Unmarshal([]byte(matches), &r.Matches) // written by json.Marshal; a damaged value loses only the match detail
		}
		r.SetLight()
		out = append(out, r)
	}
	return out, rows.Err()
}

// AlertQuery is the history alert query condition.
type AlertQuery struct {
	From, To time.Time
	Text     string // keyword contained in the rule name, target or content
	Host     string
	BeforeID int64
	Limit    int

	// These look only at the alerts of a notification, and there Text is a list of words that may also be in the log lines.
	Push int64   // the notification they went out with
	IDs  []int64 // these alerts, when not nil
}

// AlertRow is one alert in a query result.
type AlertRow struct {
	ID int64 `json:"id"`
	rules.Alert
}

// QueryAlerts queries history alerts by condition, newest first.
func (s *Store) QueryAlerts(ctx context.Context, q AlertQuery) ([]AlertRow, error) {
	where, args := []string{"1=1"}, []any{}
	add := func(c string, a ...any) { where = append(where, c); args = append(args, a...) }
	if !q.From.IsZero() {
		add("ts >= ?", q.From.UnixMilli())
	}
	if !q.To.IsZero() {
		add("ts < ?", q.To.UnixMilli())
	}
	if q.Host != "" {
		add("(host = ? OR addr = ?)", q.Host, q.Host)
	}
	if q.Push > 0 {
		add("push_id = ?", q.Push)
	}
	if q.IDs != nil {
		ids, err := json.Marshal(q.IDs)
		if err != nil {
			return nil, err
		}
		add("id IN (SELECT value FROM json_each(?))", string(ids))
	}
	if q.Push > 0 || q.IDs != nil {
		for _, w := range strings.Fields(q.Text) {
			add(alertWords, repeat("%"+likeEscape(w)+"%", 6)...)
		}
	} else if t := strings.TrimSpace(q.Text); t != "" {
		p := "%" + likeEscape(t) + "%"
		add(`(rule LIKE ? ESCAPE '\' OR key LIKE ? ESCAPE '\' OR text LIKE ? ESCAPE '\')`, p, p, p)
	}
	if q.BeforeID > 0 {
		add("id < ?", q.BeforeID)
	}
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, data FROM alerts a WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertRow{}
	for rows.Next() {
		var r AlertRow
		var d string
		if err := rows.Scan(&r.ID, &d); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(d), &r.Alert); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	alerts := make([]rules.Alert, len(out))
	for i := range out {
		alerts[i] = out[i].Alert
	}
	s.overlayAcks(alerts, time.Now())
	s.overlayRecoveries(alerts)
	for i := range out {
		out[i].RecoveredAt = alerts[i].RecoveredAt
		out[i].AckedBy, out[i].AckNote, out[i].AckPermanent = alerts[i].AckedBy, alerts[i].AckNote, alerts[i].AckPermanent
	}
	return out, nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

type Stats struct {
	Total    int            `json:"total"`
	ByLevel  map[string]int `json:"by_level"`
	Hosts    int            `json:"hosts"` // distinct hosts in the last 60 minutes (TopHosts is capped at 10)
	TopHosts []HostCount    `json:"top_hosts"`
	PerMin   []int          `json:"per_min"` // per-minute counts for the last 60 minutes, oldest first
	Any      bool           `json:"any"`     // whether the DB has ever held a log (not limited to 60 minutes); the console uses it to decide whether to show onboarding
}

type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// warmBuckets rebuilds per-minute statistics from the last 60 minutes of logs in the DB. Without it, after a restart or upgrade
// the overview shows 0 entries and prompts "no logs received yet" while the log table below is full.
func (s *Store) warmBuckets(now time.Time) error {
	s.any.Store(s.hasLogs())
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shardsFor(now.Add(-time.Hour).UnixMilli(), 0, 0) {
		if err := s.warmFrom(sh.db, now); err != nil {
			return fmt.Errorf("cannot read recent log statistics: %w", err)
		}
	}
	return nil
}

// warmFrom counts the last 60 minutes of logs in one DB into the per-minute statistics (the caller holds s.mu).
func (s *Store) warmFrom(db *sql.DB, now time.Time) error {
	rows, err := db.Query(`SELECT ts, severity, COALESCE(host,''), source FROM logs WHERE ts > ?`, now.Add(-time.Hour).UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ts int64
		var sev int
		var host, src string
		if err := rows.Scan(&ts, &sev, &host, &src); err != nil {
			return err
		}
		min := ts / 60000
		b := s.buckets[min]
		if b == nil {
			b = &Bucket{ByLevel: map[string]int{}, ByHost: map[string]int{}}
			s.buckets[min] = b
		}
		b.Total++
		if sev >= 0 && sev < len(syslog.Severity) {
			b.ByLevel[syslog.Severity[sev]]++
		}
		if host == "" {
			host = src
		}
		b.ByHost[host]++
	}
	return rows.Err()
}

// Stats summarizes the last 60 minutes.
func (s *Store) Stats(now time.Time) Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{ByLevel: map[string]int{}, PerMin: make([]int, 60), TopHosts: []HostCount{}, Any: s.any.Load()}
	hosts := map[string]int{}
	cur := now.Unix() / 60
	for k, b := range s.buckets {
		if k <= cur-60 || k > cur {
			continue
		}
		st.PerMin[59-(cur-k)] = b.Total
		st.Total += b.Total
		for l, n := range b.ByLevel {
			st.ByLevel[l] += n
		}
		for h, n := range b.ByHost {
			hosts[h] += n
		}
	}
	st.Hosts = len(hosts)
	for h, n := range hosts {
		st.TopHosts = append(st.TopHosts, HostCount{h, n})
	}
	sort.Slice(st.TopHosts, func(i, j int) bool { return st.TopHosts[i].Count > st.TopHosts[j].Count })
	if len(st.TopHosts) > 10 {
		st.TopHosts = st.TopHosts[:10]
	}
	return st
}

// Subscribe subscribes to the live log stream; the returned cancel function must be called.
func (s *Store) Subscribe() (chan syslog.Message, func()) {
	c := make(chan syslog.Message, 256)
	s.mu.Lock()
	s.subs[c] = struct{}{}
	s.mu.Unlock()
	return c, func() {
		s.mu.Lock()
		delete(s.subs, c)
		s.mu.Unlock()
	}
}

// Close closes the database after writing queued logs. Later Add calls count as write errors.
func (s *Store) Close() error {
	s.qmu.Lock()
	if s.closed {
		s.qmu.Unlock()
		return nil
	}
	s.closed = true
	close(s.q)
	s.qmu.Unlock()
	<-s.done
	s.flushHealth()
	return errors.Join(s.closeShards(), s.db.Close())
}
