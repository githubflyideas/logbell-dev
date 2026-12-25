package portmon

import "strings"

// Rules of the alerts the monitor raises. Nothing but the monitor knows when such a problem is over.
const (
	RuleUnreachable = "SNMP device unreachable" // only for devices with AlertUnreachable
	RuleLink        = "Port link down"
	RuleSurge       = "Port traffic surge"
	RuleDrop        = "Port traffic drop"
)

// Rules lists them.
var Rules = []string{RuleUnreachable, RuleLink, RuleSurge, RuleDrop}

// Ref names one alert: the rule and what it is about.
type Ref struct{ Rule, Key string }

func (d DeviceConfig) snmpKey() string { return d.Name + "/snmp" }

func (d DeviceConfig) portKey(port, what string) string { return d.Name + "/" + port + "/" + what }

func trafficRule(state string) string {
	if state == "drop" {
		return RuleDrop
	}
	return RuleSurge
}

// open lists the alerts of a device whose end has not been reported.
func (dr *deviceRuntime) open(d DeviceConfig) map[Ref]bool {
	out := map[Ref]bool{}
	if dr == nil {
		return out
	}
	if dr.downAlerting {
		out[Ref{RuleUnreachable, d.snmpKey()}] = true
	}
	for _, p := range d.Ports {
		pr := dr.ports[p.Index]
		if pr == nil {
			continue
		}
		if pr.downAlerting {
			out[Ref{RuleLink, d.portKey(p.Name, "link")}] = true
		}
		for what, st := range map[string]*dirState{"inbound": &pr.in, "outbound": &pr.out} {
			if st.alerting != "" {
				out[Ref{trafficRule(st.alerting), d.portKey(p.Name, what)}] = true
			}
		}
	}
	return out
}

// silent forgets which alerts were raised. What is still wrong is reported again.
func (dr *deviceRuntime) silent() {
	dr.downAlerting = false
	for _, pr := range dr.ports {
		pr.downAlerting, pr.in.alerting, pr.out.alerting = false, "", ""
	}
}

// unknown notes that the port could not be read: what was read before no longer holds.
func (pr *portRuntime) unknown() {
	pr.status.OperStatus, pr.status.HasIn, pr.status.HasOut = 0, false, false
}

// Resume takes over the problems that were open when the program stopped: without it, a port that came
// back in the meantime would never be reported as recovered. It returns those that nothing watches any
// more. Call it after Load and before Start.
func (m *Monitor) Resume(open []Ref) (gone []Ref) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ref := range open {
		if !m.resume(ref) {
			gone = append(gone, ref)
		}
	}
	return gone
}

func (m *Monitor) resume(ref Ref) bool {
	for _, d := range m.devices {
		if !d.Enabled || !strings.HasPrefix(ref.Key, d.Name+"/") {
			continue
		}
		ports := d.activePorts()
		if ref.Rule == RuleUnreachable && ref.Key == d.snmpKey() && d.AlertUnreachable && len(ports) > 0 {
			m.runtime(d.ID).downAlerting = true
			return true
		}
		for _, p := range ports {
			var set func(*portRuntime)
			switch ref {
			case Ref{RuleLink, d.portKey(p.Name, "link")}:
				set = func(pr *portRuntime) { pr.downAlerting = true }
			case Ref{RuleSurge, d.portKey(p.Name, "inbound")}:
				set = func(pr *portRuntime) { pr.in.alerting = "spike" }
			case Ref{RuleDrop, d.portKey(p.Name, "inbound")}:
				set = func(pr *portRuntime) { pr.in.alerting = "drop" }
			case Ref{RuleSurge, d.portKey(p.Name, "outbound")}:
				set = func(pr *portRuntime) { pr.out.alerting = "spike" }
			case Ref{RuleDrop, d.portKey(p.Name, "outbound")}:
				set = func(pr *portRuntime) { pr.out.alerting = "drop" }
			default:
				continue
			}
			dr := m.runtime(d.ID)
			if dr.ports[p.Index] == nil {
				dr.ports[p.Index] = &portRuntime{status: PortStatus{Index: p.Index, Name: p.Name, Alias: p.Alias, OperStatus: p.OperStatus, SpeedMbps: p.SpeedMbps}}
			}
			set(dr.ports[p.Index])
			return true
		}
	}
	return false
}

// runtime returns the state of a device, creating it when needed. The caller holds mu.
func (m *Monitor) runtime(id string) *deviceRuntime {
	if m.rt[id] == nil {
		m.rt[id] = &deviceRuntime{ports: map[int]*portRuntime{}}
	}
	return m.rt[id]
}
