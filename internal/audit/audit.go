// Package audit records the operation audit log: who did what, when, and from where.
//
// Maps to ISO/IEC 27001:2022 A.8.15 (logging) and A.5.28 (collection of evidence):
// Each record carries the SHA-256 of the previous one, forming a hash chain; Verify locates any modification, deletion, or insertion.
// The file is append-only (O_APPEND) with 0600 permissions.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one audit record.
type Entry struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`           // e.g. login, login_failed, rules.update, user.create
	Target string    `json:"target,omitempty"` // object acted on
	Result string    `json:"result"`           // ok / fail
	Detail string    `json:"detail,omitempty"` // redacted detail
	Prev   string    `json:"prev"`
	Hash   string    `json:"hash"`
}

func (e Entry) sum() string {
	e.Hash = ""
	b, _ := json.Marshal(e) // plain strings, ints and a time.Time cannot fail to marshal
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Log is the audit log.
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	seq  int64
	last string
	size int64   // length of the file up to the last complete record
	ring []Entry // recent entries, for the page

	pending [][]byte // records the disk has not taken yet, oldest first
	lost    int64    // records given up because too many were waiting
	errs    int64    // write failure count
	lastErr error
}

const (
	ringSize   = 2000
	maxPending = 5000 // records kept in memory while the disk refuses them
)

// Open opens the audit log and verifies the existing hash chain. A broken chain still opens (appending continues) but returns an error for a startup warning.
func Open(dir string) (*Log, error) {
	l := &Log{path: filepath.Join(dir, "audit.jsonl")}
	vr := l.verify(1<<62, func(e Entry) {
		l.seq, l.last = e.Seq, e.Hash
		l.ring = append(l.ring, e)
		if len(l.ring) > ringSize {
			l.ring = l.ring[len(l.ring)-ringSize:]
		}
	})
	torn, err := l.trimTail()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	if torn > 0 {
		log.Printf("The last audit record was cut short, probably by a power failure; its %d bytes were moved to audit.jsonl.torn", torn)
		l.Add("system", "", "incomplete last audit record set aside", "audit.jsonl.torn", "ok", fmt.Sprintf(`{"bytes":%d}`, torn))
	}
	if !vr.OK {
		return l, fmt.Errorf("audit log integrity check failed: %s", vr.Message)
	}
	return l, nil
}

// trimTail sets the file up for appending: a record that a power failure cut short has no line
// end, and the next record would be written onto it and break the chain for good. The fragment is
// kept in a file of its own. It returns the fragment's length.
func (l *Log) trimTail() (int, error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }() // read-only
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	l.size = end
	from := max(0, end-(2<<20)) // a record is at most 1 MiB, see verify
	tail := make([]byte, end-from)
	if _, err := f.ReadAt(tail, from); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	frag := tail[bytes.LastIndexByte(tail, '\n')+1:]
	if len(frag) == 0 || (from > 0 && len(frag) == len(tail)) { // complete, or not a file this package wrote
		return 0, nil
	}
	keep, err := os.OpenFile(l.path+".torn", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = keep.Write(append(frag, '\n'))
	if err := errors.Join(err, keep.Sync(), keep.Close()); err != nil {
		return 0, err
	}
	l.size = end - int64(len(frag))
	return len(frag), os.Truncate(l.path, l.size)
}

// Add appends one record. While the disk refuses writes, records wait in memory in order, so
// that the chain is whole again once it recovers.
func (l *Log) Add(user, ip, action, target, result, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.append(Entry{User: user, IP: ip, Action: action, Target: target, Result: result, Detail: detail})
	l.noteLost()
}

// noteLost records how many records had to be given up, once writing works again. The caller holds l.mu.
func (l *Log) noteLost() {
	if n := l.lost; n > 0 && len(l.pending) == 0 {
		l.lost = 0
		l.append(Entry{User: "system", Action: "audit records lost while the disk was unavailable", Result: "fail", Detail: fmt.Sprintf(`{"records":%d}`, n)})
	}
}

func (l *Log) append(e Entry) {
	if len(l.pending) >= maxPending {
		if l.flush(); len(l.pending) >= maxPending { // given up without taking a sequence number, so the chain stays whole
			l.lost++
			return
		}
	}
	l.seq++
	e.Seq, e.Time, e.Prev = l.seq, time.Now().UTC(), l.last
	e.Hash = e.sum()
	l.last = e.Hash
	b, _ := json.Marshal(e) // plain strings, ints and a time.Time cannot fail to marshal
	l.pending = append(l.pending, append(b, '\n'))
	l.ring = append(l.ring, e)
	if len(l.ring) > ringSize {
		l.ring = l.ring[len(l.ring)-ringSize:]
	}
	l.flush()
}

// flush writes the waiting records. The caller holds l.mu.
func (l *Log) flush() {
	if len(l.pending) == 0 || l.f == nil {
		return
	}
	var err error
	for len(l.pending) > 0 && err == nil {
		b := l.pending[0]
		var n int
		if n, err = l.f.Write(b); err == nil {
			l.size += int64(len(b))
			l.pending = l.pending[1:]
		} else if n > 0 { // take a half-written record back, or the retry would be appended to it
			err = errors.Join(err, os.Truncate(l.path, l.size))
		}
	}
	if err == nil {
		err = l.f.Sync() // audit records must not be lost to a power cut
	}
	if err != nil { // write failures must not be silent: count, log, and report in health checks
		l.errs++
		l.lastErr = err
		log.Printf("Critical: cannot write the audit log (%d failures so far, %d records waiting): %v", l.errs, len(l.pending), err)
	}
}

// Retry writes records that are waiting for the disk to recover. Called once a minute.
func (l *Log) Retry() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flush()
	l.noteLost()
}

// WriteHealth reports audit-log write status: ok is false while records wait for the disk or have been given up.
func (l *Log) WriteHealth() (ok bool, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pending) > 0 || l.lost > 0 {
		return false, fmt.Sprintf("%d write failures, %d records waiting, %d lost, latest error: %v", l.errs, len(l.pending), l.lost, l.lastErr)
	}
	return true, ""
}

// Recent returns the latest records, newest first.
func (l *Log) Recent(n int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]Entry, 0, n)
	for i := len(l.ring) - 1; i >= len(l.ring)-n; i-- {
		out = append(out, l.ring[i])
	}
	return out
}

// Result is an integrity verification result.
type Result struct {
	OK      bool   `json:"ok"`
	Count   int64  `json:"count"`
	Message string `json:"message"`
	Last    string `json:"last_hash,omitempty"` // can be copied to paper or an external system for later comparison
}

// Verify checks the whole file hash chain from the start.
func (l *Log) Verify() Result {
	l.mu.Lock()
	size := l.size
	l.mu.Unlock()
	return l.verify(size, nil) // outside the lock: reading a large file must not hold up everyone else's changes
}

// verify checks the first size bytes of the file.
func (l *Log) verify(size int64, each func(Entry)) Result {
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return Result{OK: true, Message: "no records yet"}
	}
	if err != nil {
		return Result{Message: err.Error()}
	}
	defer func() { _ = f.Close() }() // read-only
	sc := bufio.NewScanner(io.LimitReader(f, size))
	sc.Buffer(make([]byte, 1<<20), 2<<20)
	complete := true // whether the line just read ends with a line feed
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		adv, tok, err := bufio.ScanLines(data, atEOF)
		complete = adv > 0 && data[adv-1] == '\n'
		return adv, tok, err
	})
	var prev string
	var n int64
	torn := 0
	for sc.Scan() {
		if !complete { // a last record cut short; Open sets it aside
			break
		}
		n++
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			// Up to 3.7.2 the record after a power failure was written onto the one it had cut short.
			i := bytes.LastIndex(sc.Bytes(), []byte(`{"seq":`))
			if i <= 0 || json.Unmarshal(sc.Bytes()[i:], &e) != nil {
				return Result{Count: n, Message: fmt.Sprintf("line %d cannot be parsed; it may have been altered or truncated", n)}
			}
			torn++ // the record itself still has to pass every check below
		}
		if e.Seq != n {
			return Result{Count: n, Message: fmt.Sprintf("line %d has sequence number %d; records may have been deleted or inserted", n, e.Seq)}
		}
		if e.Prev != prev {
			return Result{Count: n, Message: fmt.Sprintf("record %d does not chain to the previous hash; an earlier record may have been altered or deleted", n)}
		}
		if e.sum() != e.Hash {
			return Result{Count: n, Message: fmt.Sprintf("record %d does not match its hash and has been altered", n)}
		}
		prev = e.Hash
		if each != nil {
			each(e)
		}
	}
	if err := sc.Err(); err != nil {
		return Result{Count: n, Message: err.Error()}
	}
	msg := fmt.Sprintf("%d records, hash chain intact", n)
	if torn > 0 {
		msg += fmt.Sprintf(" (%d incomplete records from power failures ignored)", torn)
	}
	return Result{OK: true, Count: n, Last: prev, Message: msg}
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	l.flush()
	return l.f.Close()
}
