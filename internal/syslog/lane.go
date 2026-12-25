package syslog

import (
	"hash/maphash"
	"sync"
)

// lane is one worker's queue. Every log of a source goes through the same lane, so a device's logs
// are archived, matched and stored in the order they arrived: a port that goes down and comes
// back within a millisecond must not be recorded as coming back first. How much may wait is
// limited by the pipeline's budgets, over all lanes together, so one busy source can use all of it.
type lane struct {
	mu     sync.Mutex
	more   sync.Cond
	items  []raw
	closed bool
}

func newLanes(n int) []*lane {
	out := make([]*lane, n)
	for i := range out {
		out[i] = &lane{}
		out[i].more.L = &out[i].mu
	}
	return out
}

var laneSeed = maphash.MakeSeed()

func laneOf(lanes []*lane, src string) *lane {
	return lanes[maphash.String(laneSeed, src)%uint64(len(lanes))]
}

func (l *lane) push(r raw) {
	l.mu.Lock()
	l.items = append(l.items, r)
	l.mu.Unlock()
	l.more.Signal()
}

// take waits for logs and returns all that are waiting, oldest first; empty means closed and drained.
// spare is the slice of the previous call, reused for the next logs.
func (l *lane) take(spare []raw) []raw {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.items) == 0 && !l.closed {
		l.more.Wait()
	}
	out := l.items
	clear(spare) // or the logs already handled would stay in memory
	if cap(spare) > 4096 {
		spare = nil // grown in a burst
	}
	l.items = spare[:0]
	return out
}

func (l *lane) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.more.Broadcast()
}
