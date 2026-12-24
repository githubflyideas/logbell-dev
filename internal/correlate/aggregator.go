package correlate

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

const digestPendingSchema = `
CREATE TABLE IF NOT EXISTS digest_pending (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	group_key  TEXT    NOT NULL,
	alert_json TEXT    NOT NULL,
	created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_digest_pending_group
	ON digest_pending(group_key, id);
`

// AggregatorConfig tunes the pre-notification spatio-temporal digest valve.
// Setting GroupWait <= 0 disables batching and forwards every alert immediately.
type AggregatorConfig struct {
	GroupWait     time.Duration // initial wait to collect a burst before first send (default 15s)
	GroupInterval time.Duration // interval between follow-up digests while a storm continues (default 60s)
	PageSize      int           // max affected targets per notification page before auto-paginating (default 50; never truncates)
	MaxSamples    int           // max representative samples attached to a digest (default 10)
}

// DefaultAggregatorConfig returns production defaults for zero-flood alert digests.
func DefaultAggregatorConfig() AggregatorConfig {
	return AggregatorConfig{
		GroupWait:     15 * time.Second,
		GroupInterval: 60 * time.Second,
		PageSize:      50,
		MaxSamples:    10,
	}
}

func (c AggregatorConfig) normalized() AggregatorConfig {
	if c.GroupWait < 0 {
		c.GroupWait = 0
	}
	if c.GroupInterval <= 0 {
		c.GroupInterval = 60 * time.Second
	}
	if c.PageSize <= 0 {
		c.PageSize = 50
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = 10
	}
	return c
}

// AggregatorStats exposes live flood-reduction telemetry.
type AggregatorStats struct {
	Received       int64 `json:"received"`
	Emitted        int64 `json:"emitted"`
	Collapsed      int64 `json:"collapsed"`
	Recovered      int64 `json:"recovered"`
	PersistErrors  int64 `json:"persist_errors"`
	PendingBuckets int   `json:"pending_buckets"`
}

type digestBucket struct {
	key        string
	maxRowID   int64
	first      rules.Alert
	firstAt    time.Time
	lastAt     time.Time
	totalHits  int
	alertCount int
	sentCount  int
	maxLevel   string
	maxSamples int
	keys       map[string]int
	samples    []string
	sampleSeen map[string]struct{}
	timer      *time.Timer
	ongoing    bool
}

// Aggregator sits between alert evaluation and notification delivery, collapsing
// rapid bursts and multi-port device storms into concise, zero-truncation digests
// (automatically paginating very large target lists so mobile clients see every
// affected target). When backed by SQLite (NewDurableAggregator), pending alerts
// survive hard process crashes (kill -9 / OOM) and are flushed on restart.
type Aggregator struct {
	cfg     AggregatorConfig
	db      *sql.DB
	emit    func(rules.Alert)
	OnError func(op string, err error) // optional error observer for SQLite persistence failures
	mu      sync.Mutex
	buckets map[string]*digestBucket
	closed  bool

	received      atomic.Int64
	emitted       atomic.Int64
	collapsed     atomic.Int64
	recovered     atomic.Int64
	persistErrors atomic.Int64
}

// NewAggregator creates an in-memory spatio-temporal alert digest valve.
func NewAggregator(cfg AggregatorConfig, emit func(rules.Alert)) *Aggregator {
	return &Aggregator{
		cfg:     cfg.normalized(),
		emit:    emit,
		buckets: make(map[string]*digestBucket),
	}
}

// NewDurableAggregator creates a crash-safe digest valve backed by SQLite.
// Call RecoverPending() after startup to flush any buffered alerts left behind
// by an unclean crash.
func NewDurableAggregator(cfg AggregatorConfig, db *sql.DB, emit func(rules.Alert)) (*Aggregator, error) {
	if db != nil {
		if _, err := db.Exec(digestPendingSchema); err != nil {
			return nil, fmt.Errorf("init digest_pending schema: %w", err)
		}
	}
	return &Aggregator{
		cfg:     cfg.normalized(),
		db:      db,
		emit:    emit,
		buckets: make(map[string]*digestBucket),
	}, nil
}

// SetConfig hot-updates the aggregator configuration at runtime without restart.
// If batching is disabled (GroupWait == 0), any currently buffered buckets are
// flushed immediately so no alerts stay stranded.
func (a *Aggregator) SetConfig(cfg AggregatorConfig) {
	norm := cfg.normalized()
	a.mu.Lock()
	a.cfg = norm
	disable := norm.GroupWait <= 0
	a.mu.Unlock()
	if disable {
		a.Flush()
	}
}

// Config returns the active aggregator configuration.
func (a *Aggregator) Config() AggregatorConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg
}

// RecoverPending loads any buffered alerts persisted before a crash, groups
// them by digest key, emits their summaries, and clears digest_pending.
func (a *Aggregator) RecoverPending() int {
	if a.db == nil || a.emit == nil {
		return 0
	}
	rows, err := a.db.Query(`SELECT id, group_key, alert_json FROM digest_pending ORDER BY id ASC`)
	if err != nil {
		a.noteError("recover pending digest query", err)
		return 0
	}
	type pendingRow struct {
		id  int64
		key string
		al  rules.Alert
	}
	var all []pendingRow
	for rows.Next() {
		var r pendingRow
		var raw string
		if err := rows.Scan(&r.id, &r.key, &raw); err != nil {
			continue
		}
		if err := json.Unmarshal([]byte(raw), &r.al); err != nil {
			continue
		}
		all = append(all, r)
	}
	_ = rows.Close()
	if len(all) == 0 {
		return 0
	}

	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()

	grouped := make(map[string]*digestBucket)
	var order []string
	var maxID int64
	for _, r := range all {
		if r.id > maxID {
			maxID = r.id
		}
		b, ok := grouped[r.key]
		if !ok {
			b = newDigestBucket(r.key, r.al, cfg.MaxSamples)
			grouped[r.key] = b
			order = append(order, r.key)
		} else {
			b.add(r.al)
		}
	}

	emittedCount := 0
	for _, k := range order {
		b := grouped[k]
		parts := buildDigestParts(b, cfg)
		if b.alertCount > len(parts) {
			a.collapsed.Add(int64(b.alertCount - len(parts)))
		}
		a.recovered.Add(int64(b.alertCount))
		for _, p := range parts {
			a.emitted.Add(1)
			emittedCount++
			a.emit(p)
		}
	}
	if _, err := a.db.Exec(`DELETE FROM digest_pending WHERE id <= ?`, maxID); err != nil {
		a.noteError("clear recovered pending digest", err)
	}
	return emittedCount
}

// Submit feeds a notifiable alert into the digest valve.
// Returns true if the alert was buffered into a digest bucket, or false if sent immediately.
func (a *Aggregator) Submit(al rules.Alert) bool {
	a.received.Add(1)
	if a.emit == nil {
		return false
	}

	a.mu.Lock()
	wait := a.cfg.GroupWait
	interval := a.cfg.GroupInterval
	maxSamples := a.cfg.MaxSamples
	if wait <= 0 || a.closed {
		a.mu.Unlock()
		a.emitted.Add(1)
		a.emit(al)
		return false
	}

	gkey := digestGroupKey(al)

	// Recovery fast-path: flush any pending firing bucket for this group first,
	// then forward the recovery immediately without delay.
	if al.Recovered {
		var pending []rules.Alert
		var maxRowID int64
		if b, ok := a.buckets[gkey]; ok {
			pending, maxRowID = a.takeBucketLocked(gkey, b)
		}
		a.mu.Unlock()
		if len(pending) > 0 {
			for _, p := range pending {
				a.emitted.Add(1)
				a.emit(p)
			}
			a.deletePendingUpTo(gkey, maxRowID)
		}
		a.emitted.Add(1)
		a.emit(al)
		return false
	}

	// Persist before releasing lock so a crash immediately after Submit never loses al.
	// If durable persistence fails, fail open and emit immediately rather than holding
	// an unpersisted alert only in volatile RAM.
	rowID, perr := a.persistPending(gkey, al)
	if perr != nil {
		a.mu.Unlock()
		a.emitted.Add(1)
		a.emit(al)
		return false
	}

	b, ok := a.buckets[gkey]
	if !ok {
		b = newDigestBucket(gkey, al, maxSamples)
		b.maxRowID = rowID
		a.buckets[gkey] = b
		b.timer = time.AfterFunc(wait, func() {
			a.flushKey(gkey, b)
		})
		a.mu.Unlock()
		return true
	}

	b.add(al)
	if rowID > b.maxRowID {
		b.maxRowID = rowID
	}
	if b.timer == nil {
		b.timer = time.AfterFunc(interval, func() {
			a.flushKey(gkey, b)
		})
	}
	a.mu.Unlock()
	return true
}

// Flush immediately emits all pending digest buckets, then deletes only the flushed rows.
func (a *Aggregator) Flush() {
	type item struct {
		key      string
		maxRowID int64
		parts    []rules.Alert
	}
	var out []item
	a.mu.Lock()
	for k, b := range a.buckets {
		if parts, maxID := a.takeBucketLocked(k, b); len(parts) > 0 {
			out = append(out, item{key: k, maxRowID: maxID, parts: parts})
		}
	}
	a.mu.Unlock()
	for _, it := range out {
		for _, p := range it.parts {
			a.emitted.Add(1)
			a.emit(p)
		}
		a.deletePendingUpTo(it.key, it.maxRowID)
	}
}

// Close stops all pending timers and synchronously flushes every remaining bucket
// so no alert is lost on graceful shutdown.
func (a *Aggregator) Close() {
	type item struct {
		key      string
		maxRowID int64
		parts    []rules.Alert
	}
	var out []item
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	for k, b := range a.buckets {
		if parts, maxID := a.takeBucketLocked(k, b); len(parts) > 0 {
			out = append(out, item{key: k, maxRowID: maxID, parts: parts})
		}
	}
	a.mu.Unlock()
	for _, it := range out {
		for _, p := range it.parts {
			a.emitted.Add(1)
			a.emit(p)
		}
		a.deletePendingUpTo(it.key, it.maxRowID)
	}
}

// Stats returns current flood-reduction counters.
func (a *Aggregator) Stats() AggregatorStats {
	a.mu.Lock()
	pending := 0
	for _, b := range a.buckets {
		if b.alertCount > 0 {
			pending++
		}
	}
	a.mu.Unlock()
	return AggregatorStats{
		Received:       a.received.Load(),
		Emitted:        a.emitted.Load(),
		Collapsed:      a.collapsed.Load(),
		Recovered:      a.recovered.Load(),
		PersistErrors:  a.persistErrors.Load(),
		PendingBuckets: pending,
	}
}

func (a *Aggregator) noteError(op string, err error) {
	if err == nil {
		return
	}
	a.persistErrors.Add(1)
	if a.OnError != nil {
		a.OnError(op, err)
	}
}

func (a *Aggregator) persistPending(gkey string, al rules.Alert) (int64, error) {
	if a.db == nil {
		return 0, nil
	}
	b, err := json.Marshal(al)
	if err != nil {
		a.noteError("marshal pending digest", err)
		return 0, err
	}
	res, err := a.db.Exec(
		`INSERT INTO digest_pending(group_key, alert_json, created_ms) VALUES(?, ?, ?)`,
		gkey, string(b), time.Now().UTC().UnixMilli(),
	)
	if err != nil {
		a.noteError("persist pending digest", err)
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		a.noteError("read pending digest rowid", err)
		return 0, err
	}
	return id, nil
}

func (a *Aggregator) deletePendingUpTo(gkey string, maxRowID int64) {
	if a.db == nil || maxRowID <= 0 {
		return
	}
	if _, err := a.db.Exec(`DELETE FROM digest_pending WHERE group_key = ? AND id <= ?`, gkey, maxRowID); err != nil {
		a.noteError("delete pending digest", err)
	}
}

func (a *Aggregator) flushKey(gkey string, expected *digestBucket) {
	var parts []rules.Alert
	var batchMaxID int64
	a.mu.Lock()
	b, ok := a.buckets[gkey]
	if !ok || b != expected {
		a.mu.Unlock()
		return
	}
	b.timer = nil
	if b.alertCount == 0 {
		delete(a.buckets, gkey)
		a.mu.Unlock()
		return
	}

	parts = buildDigestParts(b, a.cfg)
	batchMaxID = b.maxRowID
	if b.alertCount > len(parts) {
		a.collapsed.Add(int64(b.alertCount - len(parts)))
	}
	b.sentCount++
	b.ongoing = true
	b.resetBatch()

	if a.closed || a.cfg.GroupWait <= 0 {
		delete(a.buckets, gkey)
	} else {
		interval := a.cfg.GroupInterval
		b.timer = time.AfterFunc(interval, func() {
			a.flushKey(gkey, b)
		})
	}
	a.mu.Unlock()

	if len(parts) > 0 {
		for _, p := range parts {
			a.emitted.Add(1)
			a.emit(p)
		}
		a.deletePendingUpTo(gkey, batchMaxID)
	}
}

func (a *Aggregator) takeBucketLocked(gkey string, b *digestBucket) ([]rules.Alert, int64) {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	delete(a.buckets, gkey)
	if b.alertCount == 0 {
		return nil, 0
	}
	parts := buildDigestParts(b, a.cfg)
	maxID := b.maxRowID
	if b.alertCount > len(parts) {
		a.collapsed.Add(int64(b.alertCount - len(parts)))
	}
	return parts, maxID
}

func newDigestBucket(gkey string, al rules.Alert, maxSamples int) *digestBucket {
	b := &digestBucket{
		key:        gkey,
		maxSamples: maxSamples,
		keys:       make(map[string]int),
		sampleSeen: make(map[string]struct{}),
	}
	b.add(al)
	return b
}

func (b *digestBucket) resetBatch() {
	b.maxRowID = 0
	b.alertCount = 0
	b.totalHits = 0
	b.firstAt = time.Time{}
	b.lastAt = time.Time{}
	b.maxLevel = ""
	clear(b.keys)
	b.samples = b.samples[:0]
	clear(b.sampleSeen)
}

func (b *digestBucket) add(al rules.Alert) {
	if b.alertCount == 0 {
		b.first = al
		b.firstAt = al.Time
		b.lastAt = al.Time
		b.maxLevel = al.Level
	} else {
		if !al.Time.IsZero() && (b.firstAt.IsZero() || al.Time.Before(b.firstAt)) {
			b.firstAt = al.Time
		}
		if !al.Time.IsZero() && al.Time.After(b.lastAt) {
			b.lastAt = al.Time
		}
		if severityRank(al.Level) > severityRank(b.maxLevel) {
			b.maxLevel = al.Level
		}
	}
	b.alertCount++
	c := al.Count
	if c <= 0 {
		c = 1
	}
	b.totalHits += c

	target := shortTarget(al)
	if target != "" {
		b.keys[target]++
	}
	addSample := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(b.samples) >= b.maxSamples {
			return
		}
		if _, dup := b.sampleSeen[s]; dup {
			return
		}
		b.sampleSeen[s] = struct{}{}
		b.samples = append(b.samples, s)
	}
	for _, s := range al.Samples {
		addSample(s)
	}
	if len(al.Samples) == 0 {
		addSample(al.Message)
	}
}

// buildDigestParts constructs one or more paginated summary alerts so EVERY
// affected target is listed verbatim without truncation, while keeping each
// individual notification compact for mobile channels.
func buildDigestParts(b *digestBucket, cfg AggregatorConfig) []rules.Alert {
	if b.alertCount == 1 && !b.ongoing {
		return []rules.Alert{b.first}
	}

	base := b.first
	if !b.lastAt.IsZero() {
		base.Time = b.lastAt
	}
	if b.maxLevel != "" {
		base.Level = b.maxLevel
	}
	base.Count = b.totalHits
	if len(b.samples) > 0 {
		base.Samples = append([]string(nil), b.samples...)
	}

	device := strings.TrimSpace(base.Host)
	if device == "" {
		device = strings.TrimSpace(base.Addr)
	}
	if device == "" {
		device = strings.TrimSpace(base.Key)
	}

	type kv struct {
		k string
		n int
	}
	list := make([]kv, 0, len(b.keys))
	for k, n := range b.keys {
		list = append(list, kv{k: k, n: n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].k < list[j].k
	})

	formatted := make([]string, len(list))
	for i, item := range list {
		if item.n > 1 {
			formatted[i] = fmt.Sprintf("%s (x%d)", item.k, item.n)
		} else {
			formatted[i] = item.k
		}
	}

	pageSize := cfg.PageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	totalPages := 1
	if len(formatted) > pageSize {
		totalPages = (len(formatted) + pageSize - 1) / pageSize
	}

	parts := make([]rules.Alert, 0, totalPages)
	for p := 0; p < totalPages; p++ {
		out := base
		if p > 0 {
			// Avoid repeating identical samples on continuation pages.
			out.Samples = nil
		}
		var sb strings.Builder
		if totalPages > 1 {
			fmt.Fprintf(&sb, "[Part %d/%d] ", p+1, totalPages)
		}
		if b.ongoing {
			fmt.Fprintf(&sb, "Ongoing digest (+%d alerts", b.alertCount)
		} else {
			fmt.Fprintf(&sb, "Aggregated %d alerts", b.alertCount)
		}
		if b.totalHits > b.alertCount {
			fmt.Fprintf(&sb, ", %d hits", b.totalHits)
		}
		if device != "" {
			fmt.Fprintf(&sb, " on %s", device)
		}
		if span := b.lastAt.Sub(b.firstAt).Round(time.Second); span > 0 {
			fmt.Fprintf(&sb, " over %s", span)
		}
		if len(formatted) > 0 {
			start := p * pageSize
			end := min(start+pageSize, len(formatted))
			fmt.Fprintf(&sb, "\nAffected (%d total, showing %d-%d):", len(formatted), start+1, end)
			for _, line := range formatted[start:end] {
				fmt.Fprintf(&sb, "\n- %s", line)
			}
		}
		out.Text = sb.String()
		parts = append(parts, out)
	}
	return parts
}

func digestGroupKey(al rules.Alert) string {
	dev := strings.ToLower(strings.TrimSpace(al.Host))
	if dev == "" {
		dev = strings.ToLower(strings.TrimSpace(al.Addr))
	}
	if dev == "" {
		dev = strings.ToLower(strings.TrimSpace(al.Key))
	}
	if m := strings.TrimSpace(al.Merged); m != "" {
		return dev + "\x00merged:" + strings.ToLower(m)
	}
	return dev + "\x00rule:" + strings.ToLower(strings.TrimSpace(al.Rule))
}

func shortTarget(al rules.Alert) string {
	k := strings.TrimSpace(al.Key)
	if k == "" {
		return ""
	}
	if idx := strings.IndexByte(k, '|'); idx >= 0 && idx+1 < len(k) {
		return strings.TrimSpace(k[idx+1:])
	}
	return k
}

func severityRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical", "crit", "emerg", "alert", "err", "error":
		return 3
	case "warning", "warn":
		return 2
	case "info", "notice", "debug":
		return 1
	default:
		return 0
	}
}
