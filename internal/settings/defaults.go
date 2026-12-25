package settings

import (
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func d(x time.Duration) rules.Duration { return rules.Duration(x) }

// DefaultRules are the built-in log rules on first startup: 7 generic rules plus the verified high-frequency vendor faults, all with no cooldown.
// they are the greyed-out ones on the rules page; ticking enables them. Installs with existing config are unaffected.
// Thresholds follow common settings from the LibreNMS, awesome-prometheus-alerts, and Graylog communities.
func DefaultRules() []rules.Rule {
	ev := func(e ...string) []string { return e }
	base := []rules.Rule{
		// Network devices
		{Enabled: true, Severity: "critical", Name: "Device restart", Events: ev("reboot")},
		{Enabled: true, Severity: "warning", Name: "Port down", Events: ev("port_down"), GroupFields: []string{"interface"}},
		{Enabled: false, Severity: "warning", Name: "Port flapping (4 or more up/down in 10 minutes)", Events: ev("port_down", "port_up"), GroupFields: []string{"interface"},
			Count: 4, Window: d(10 * time.Minute), Cooldown: d(30 * time.Minute)},
		{Enabled: false, Severity: "warning", Name: "Port error-disabled (err-disable)", Events: ev("port_errdisable"), GroupFields: []string{"interface"}},
		{Enabled: false, Severity: "warning", Name: "Optical module fault", Events: ev("optic_alarm"), Cooldown: d(30 * time.Minute)},
		{Enabled: true, Severity: "critical", Name: "BGP neighbor down", Events: ev("bgp_down"), NotifyUp: true},
		{Enabled: true, Severity: "critical", Name: "OSPF / IS-IS neighbor down", Events: ev("ospf_down", "isis_down"), NotifyUp: true},
		{Enabled: false, Severity: "warning", Name: "BFD / LDP / VPN tunnel down", Events: ev("bfd_down", "ldp_down", "vpn_down")},
		{Enabled: true, Severity: "critical", Name: "Loop / MAC flapping / broadcast storm", Events: ev("loop")},
		{Enabled: false, Severity: "warning", Name: "Active/standby switchover", Events: ev("ha_switch")},
		{Enabled: false, Severity: "warning", Name: "Frequent spanning tree changes (5 or more in 10 minutes)", Events: ev("stp_change"), Count: 5, Window: d(10 * time.Minute), Cooldown: d(30 * time.Minute)},
		{Enabled: false, Severity: "warning", Name: "IP address conflict", Events: ev("arp_conflict"), Cooldown: d(30 * time.Minute)},
		{Enabled: false, Severity: "warning", Name: "Forwarding table full (ARP / MAC / route / TCAM)", Events: ev("table_full"), Cooldown: d(30 * time.Minute)},
		{Enabled: true, Severity: "critical", Name: "Power / fan / temperature / UPS fault", Events: ev("power_fail", "fan_fail", "temp_high", "ups_battery")},
		{Enabled: false, Severity: "warning", Name: "High CPU or memory usage", Events: ev("cpu_high", "mem_high"), Cooldown: d(30 * time.Minute)},
		{Enabled: false, Severity: "info", Name: "Configuration changed", Events: ev("config_change"), Cooldown: d(time.Minute)},
		{Enabled: true, Severity: "critical", Name: "Emergency or alert severity log", Events: ev("emergency")},
		{Enabled: false, Severity: "warning", Name: "Error log flood (100 or more in 5 minutes)", Events: ev("error_or_above"), Count: 100, Window: d(5 * time.Minute)},
		{Enabled: false, Severity: "info", Name: "Successful device login", Events: ev("login_ok"), GroupFields: []string{"user"}},
		{Enabled: false, Severity: "warning", Name: "Login brute force (5 or more failures from one source in 5 minutes)", Events: ev("login_fail"), GroupFields: []string{"src_ip"}, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)},
		{Enabled: false, Severity: "critical", Name: "Login failure flood (20 or more failures from one source in 5 minutes)", Events: ev("login_fail"), GroupFields: []string{"src_ip"}, Count: 20, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)},
	}
	return append(base, DefaultVendorRules()...)
}
