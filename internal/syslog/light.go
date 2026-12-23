package syslog

import "strings"

// Some logs are shown as the lightest entries, in a paler colour, whatever severity the device gave them:
//   - recovery: "alarm cleared", "recovers", "returned to normal": the trouble is over;
//   - config:   configuration operations and their failures ("Failed to create shortcut", "Deleted URL item",
//     "-Slot=2; Failed to enable local proxy ARP"): something an operator did, not a fault in the network;
//   - unverified: the log matched an event that has no vendor sample or real device log behind it yet.
// Only the display changes: the stored severity, rules and alerts stay as they were.

var reConfigOp = rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue|clear|undo|restore|refresh)|` +
	`^[^ ]+ [^ ]+ (deleted|added|created|modified|configured|cleared) (the )?(url|shortcut|policy|context|gateway|user|item|list|entry|rule|configuration)\b`)

func (m *Message) lightReason(recovered bool) string {
	if recovered {
		return "recovery"
	}
	if reConfigOp.MatchString(m.low) {
		return "config"
	}
	for _, id := range m.Events {
		if e := catalogByID[id]; e != nil && e.Unverified {
			return "unverified"
		}
	}
	return ""
}

// SetLight recomputes Light for a log read back from storage (it is not stored).
func (m *Message) SetLight() {
	m.lowMsg = strings.ToLower(head(m.Message, classifyMax))
	m.low = strings.ToLower(m.Module+" "+m.Mnemonic+" ") + m.lowMsg
	m.Light = m.lightReason(reRecovery.MatchString(m.low))
	m.low, m.lowMsg = "", ""
}
