package portmon

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"
)

// Every port is read at its own interval, or at that of its device. The readings of a device fall on a
// common grid, so that ports with different intervals share a request, and the grid of each device is
// shifted, so that many devices are not asked in the same second.

const (
	// quickEvery is the pace while it is to be confirmed that something is wrong, or over again.
	quickEvery = 10 * time.Second
	// quickAlert is how long an open alert is watched at that pace. A port that is down for days is not worth it.
	quickAlert = 10 * time.Minute
	// maxRetry is the longest a device that does not answer is left alone, unless its interval is longer.
	maxRetry = 5 * time.Minute
	// silentFor is how long a device has to be silent: many do not answer while they save their configuration.
	silentFor = 30 * time.Second
	// stillFor is how long a counter has to stand still until that means no traffic: many devices bring
	// their counters up to date only every few seconds, some every half minute.
	stillFor = 30 * time.Second
	// minGap separates two readings of a port when a change asks for one at once.
	minGap = 5 * time.Second

	minInterval, maxInterval = 10, 3600 // seconds
)

// every is the interval of a port.
func (d DeviceConfig) every(p PortRule) time.Duration {
	if p.IntervalSec > 0 {
		return time.Duration(p.IntervalSec) * time.Second
	}
	return time.Duration(d.IntervalSec) * time.Second
}

func (d DeviceConfig) quick() bool { return d.QuickConfirm != nil && *d.QuickConfirm }

// next is when a port read at that time is due again: at the next point of the grid. Where that would be
// too soon for a rate, the interval is shortened once to get there. It is never longer than asked for.
func (d DeviceConfig) next(read time.Time, every time.Duration) time.Time {
	h := sha256.Sum256([]byte(d.ID)) // spreads similar names evenly
	step, shift := max(1, int64(every/time.Second)), int64(binary.BigEndian.Uint32(h[:])%maxInterval)
	at := time.Unix(((read.Unix()+shift)/step+1)*step-shift, 0)
	if gap := at.Sub(read); gap < every/2 {
		return read.Add((gap + every) / 2)
	}
	return at
}

// pace is how often a port is read at the moment.
func (d DeviceConfig) pace(p PortRule, pr *portRuntime, now time.Time) time.Duration {
	if every := d.every(p); every <= quickEvery || !d.quick() || pr == nil || !pr.unsettled(now) {
		return every
	}
	return quickEvery
}

// unsettled reports whether the next reading of the port is wanted soon.
func (pr *portRuntime) unsettled(now time.Time) bool {
	if pr.hasLastIn && !pr.status.HasIn && !pr.status.NoIn || pr.hasLastOut && !pr.status.HasOut && !pr.status.NoOut {
		return true // a rate takes two readings, and somebody may be waiting to see the first
	}
	if pr.downRun > 0 && !pr.downAlerting || pr.downAlerting && now.Sub(pr.downSince) < quickAlert {
		return true
	}
	for _, st := range []*dirState{&pr.in, &pr.out} {
		if st.alerting == "" && st.upRun+st.downRun > 0 || st.alerting != "" && now.Sub(st.since) < quickAlert {
			return true
		}
	}
	return false
}

// duePorts returns the ports to read now. The caller holds mu.
func (d DeviceConfig) duePorts(dr *deviceRuntime, now time.Time) []PortRule {
	var out []PortRule
	for _, p := range d.activePorts() {
		read, known := dr.read[p.Index]
		if !known || dr.due && now.Sub(read) >= minGap || !now.Before(d.next(read, d.pace(p, dr.ports[p.Index], now))) {
			out = append(out, p)
		}
	}
	return out
}

// nextRead is when the first port of the device is due, the zero time for at once. The caller holds mu.
func (d DeviceConfig) nextRead(dr *deviceRuntime, now time.Time) (first time.Time) {
	for _, p := range d.activePorts() {
		read, known := dr.read[p.Index]
		if !known {
			return time.Time{}
		}
		if at := d.next(read, d.pace(p, dr.ports[p.Index], now)); first.IsZero() || at.Before(first) {
			first = at
		}
	}
	return first
}

// failed notes that the device did not answer. It returns whether that has lasted long enough for an
// alert, and sets the next attempt: soon until then, and later and later afterwards.
func (d DeviceConfig) failed(dr *deviceRuntime, now time.Time) bool {
	every := time.Duration(maxInterval) * time.Second
	for _, p := range d.activePorts() {
		every = min(every, d.every(p))
	}
	if dr.failRun == 0 {
		dr.failSince = now
	}
	dr.failRun++
	enough, quick := dr.failRun >= d.Confirm, d.quick() && every > quickEvery
	if quick {
		enough = enough && now.Sub(dr.failSince) >= min(silentFor, every*time.Duration(d.Confirm-1))
	}
	if !enough && !dr.downAlerting {
		if quick {
			every = quickEvery
		}
		dr.next = now.Add(every)
		return false
	}
	dr.retry = max(every, min(2*dr.retry, maxRetry))
	dr.next = now.Add(dr.retry)
	return !dr.downAlerting
}

// lasted says how long something was observed before it was reported.
func lasted(from, now time.Time) string { return fmt.Sprintf("%ds", int(now.Sub(from).Seconds())) }
