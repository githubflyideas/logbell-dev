// Package audit records the operation audit log: who did what, when, and from where.
//
// Maps to ISO/IEC 27001:2022 A.8.15 (logging) and A.5.28 (collection of evidence):
// Each record carries the SHA-256 of the previous one, forming a hash chain; Verify locates any modification, deletion, or insertion.
// The file is append-only (O_APPEND) with 0600 permissions.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	ring []Entry // recent entries, for the page

	errs    int64 // write failure count
	lastErr error
}

const ringSize = 2000

// Open opens the audit log and verifies the existing hash chain. A broken chain still opens (appending continues) but returns an error for a startup warning.
func Open(dir string) (*Log, error) {
	l := &Log{path: filepath.Join(dir, "audit.jsonl")}
	vr := l.verify(func(e Entry) {
		l.seq, l.last = e.Seq, e.Hash
		l.ring = append(l.ring, e)
		if len(l.ring) > ringSize {
			l.ring = l.ring[len(l.ring)-ringSize:]
		}
	})
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	if !vr.OK {
		return l, fmt.Errorf("audit log integrity check failed: %s", vr.Message)
	}
	return l, nil
}

// Add appends one record.
func (l *Log) Add(user, ip, action, target, result, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e := Entry{Seq: l.seq, Time: time.Now().UTC(), User: user, IP: ip, Action: action, Target: target, Result: result,
		Detail: detail, Prev: l.last}
	e.Hash = e.sum()
	l.last = e.Hash
	b, err := json.Marshal(e)
	if err == nil && l.f != nil {
		if _, err = l.f.Write(append(b, '\n')); err == nil {
			err = l.f.Sync() // audit records must not be lost to a power cut
		}
	}
	if err != nil { // write failures must not be silent: count, log, and report in health checks
		l.errs++
		l.lastErr = err
		log.Printf("Critical: cannot write the audit log (%d failures so far): %v", l.errs, err)
	}
	l.ring = append(l.ring, e)
	if len(l.ring) > ringSize {
		l.ring = l.ring[len(l.ring)-ringSize:]
	}
}

// WriteHealth reports audit-log write status: ok is false after any write error.
func (l *Log) WriteHealth() (ok bool, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.errs > 0 {
		return false, fmt.Sprintf("%d write failures, latest error: %v", l.errs, l.lastErr)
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
	defer l.mu.Unlock()
	return l.verify(nil)
}

func (l *Log) verify(each func(Entry)) Result {
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return Result{OK: true, Message: "no records yet"}
	}
	if err != nil {
		return Result{Message: err.Error()}
	}
	defer func() { _ = f.Close() }() // read-only
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var prev string
	var n int64
	for sc.Scan() {
		n++
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return Result{Count: n, Message: fmt.Sprintf("line %d cannot be parsed; it may have been altered or truncated", n)}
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
	return Result{OK: true, Count: n, Last: prev, Message: fmt.Sprintf("%d records, hash chain intact", n)}
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}
