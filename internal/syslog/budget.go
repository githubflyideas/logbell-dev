package syslog

import "sync"

// Budget limits queued data by bytes. With only a count limit, the memory ceiling depends on how long each entry is:
// 65536 switch logs of 200 bytes are about 50 MB, but 64 KB lines make it 4 GB. With a byte limit,
// queued memory is bounded however long the logs and however slow the disk. Concurrency-safe.
type Budget struct {
	mu   sync.Mutex
	cond *sync.Cond
	used int64
	max  int64
}

// NewBudget returns a budget of max bytes.
func NewBudget(max int64) *Budget {
	b := &Budget{max: max}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// Take reserves n bytes. Over the cap: with wait false it returns false at once (the caller drops and counts);
// with wait true it waits for room (reliable transports like TCP use this to push back on the sender).
// An empty budget always admits, so a single item larger than the cap still passes instead of waiting forever.
func (b *Budget) Take(n int64, wait bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.used > 0 && b.used+n > b.max {
		if !wait {
			return false
		}
		b.cond.Wait()
	}
	b.used += n
	return true
}

// Give returns n bytes.
func (b *Budget) Give(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	b.cond.Broadcast()
}

// Used returns the bytes currently reserved.
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Size estimates the memory of a parsed log: string lengths plus fixed overhead for the struct and field map.
// It only feeds queue limits, so it need not be exact, but it must grow with the content.
func (m *Message) Size() int64 {
	n := 320 + len(m.Raw) + len(m.Message) + len(m.Host) + len(m.Source) + len(m.Input) + len(m.Level) +
		len(m.Vendor) + len(m.Module) + len(m.Mnemonic) + len(m.low) + len(m.lowMsg)
	for k, v := range m.Fields {
		n += 48 + len(k) + len(v)
	}
	for _, e := range m.Events {
		n += 16 + len(e)
	}
	return int64(n)
}
