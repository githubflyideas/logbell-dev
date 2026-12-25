package portmon

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Counters are read by interface index, and many switches number their interfaces anew when they restart
// or when a module is changed. Going by the number alone, the monitor would then silently watch another
// port under the old name. So the names behind the numbers are checked at the first poll and after every
// restart of the device, and the numbers corrected.

// goneRecheck is how often a port the device no longer has is looked for: modules are put back.
const goneRecheck = 10 * time.Minute

// uptime reads the device's sysUpTime in hundredths of a second, 0 when it does not say.
func uptime(ctx context.Context, client *snmpClient, timeout time.Duration) (uint64, error) {
	vbs, err := snmpGetBatchClient(ctx, client, []string{oidSysUpTime}, timeout)
	if err != nil || len(vbs) == 0 || vbs[0].noVal {
		return 0, err
	}
	return vbs[0].uVal, nil
}

// moved compares the ports with the interface names of the device. It returns the current index of every
// port, by name; a port that is missing there is gone. Nil means that the numbers are right or that the
// device does not tell. A name the device does not know proves nothing by itself, as it can have been set
// by hand or changed on the device: only when another port has moved, or this one was gone before, the
// number is no longer trusted.
func moved(ctx context.Context, client *snmpClient, ports []PortRule, gone map[int]string, timeout time.Duration) map[string]int {
	var oids []string
	for _, p := range ports {
		oids = append(oids, fmt.Sprintf("%s.%d", oidIfName, p.Index), fmt.Sprintf("%s.%d", oidIfDescr, p.Index))
	}
	vbs, err := snmpGetBatchClient(ctx, client, oids, timeout)
	if err != nil || len(vbs) < len(oids) {
		return nil // an incomplete answer proves nothing
	}
	here := map[int]map[string]bool{}
	for _, vb := range vbs {
		for _, root := range []string{oidIfName, oidIfDescr} {
			if idx, ok := suffixIndex(vb.oid, root); ok {
				if here[idx] == nil {
					here[idx] = map[string]bool{}
				}
				here[idx][vb.sVal] = !vb.noVal
			}
		}
	}
	right := true
	for _, p := range ports {
		right = right && (here[p.Index][p.Name] || unnamed(p))
	}
	if right {
		return nil
	}
	index := map[string]int{}
	for _, root := range []string{oidIfDescr, oidIfName} { // the short name is what discovery shows, so it wins
		rows, err := walkClient(ctx, client, root, timeout)
		if err != nil {
			return nil
		}
		for _, vb := range rows {
			if idx, ok := suffixIndex(vb.oid, root); ok && vb.sVal != "" {
				index[vb.sVal] = idx
			}
		}
	}
	for _, p := range ports {
		if now := index[p.Name]; now > 0 && now != p.Index || now == 0 && gone[p.Index] != "" {
			return index
		}
	}
	return nil
}

// unnamed reports whether the port's name was made from its number because the device had none.
func unnamed(p PortRule) bool { return p.Name == "" || p.Name == fmt.Sprintf("if%d", p.Index) }

// renumber applies the indexes found by moved to a device: its settings, and what is known about its
// ports. It returns the ports the device no longer has.
func (m *Monitor) renumber(id string, index map[string]int) (gone map[int]string) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	gone = map[int]string{}
	changed := false
	devices := append([]DeviceConfig{}, m.devices...)
	for i := range devices {
		d := &devices[i]
		if d.ID != id {
			continue
		}
		dr := m.runtime(id)
		taken := map[int]bool{}
		ports := append([]PortRule{}, d.Ports...)
		state := map[int]*portRuntime{}
		var lost []int
		for j := range ports {
			p := &ports[j]
			old, now := p.Index, index[p.Name]
			if unnamed(*p) {
				now = old
			}
			if now == 0 {
				lost = append(lost, j)
				continue
			}
			if pr := dr.ports[old]; pr != nil {
				pr.status.Index = now
				state[now] = pr
			}
			taken[now] = true
			changed = changed || now != old
			p.Index = now
		}
		for _, j := range lost { // its number may belong to another port now
			p := &ports[j]
			old := p.Index
			for taken[p.Index] {
				p.Index++
				changed = true
			}
			taken[p.Index] = true
			if pr := dr.ports[old]; pr != nil {
				pr.status.Index = p.Index
				pr.unknown()
				state[p.Index] = pr
			}
			if p.Enabled && !p.Paused {
				gone[p.Index] = p.Name
			}
		}
		d.Ports, dr.ports = ports, state
	}
	if !changed {
		return gone
	}
	m.devices = devices
	if err := m.write(devices); err != nil && m.OnError != nil {
		m.OnError(fmt.Errorf("save the new interface numbers: %w", err)) // in force now, and found again after a restart
	}
	return gone
}

func goneText(gone map[int]string) string {
	var names []string
	for _, n := range gone {
		names = append(names, n)
	}
	return "the device has no port of this name any more: " + strings.Join(slices.Sorted(slices.Values(names)), ", ")
}
