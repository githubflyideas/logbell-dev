package rules

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// Minor logs (cleared alarms, configuration failures, unverified events) count as the lightest level:
// a severity rule does not fire on them, while a rule naming the event itself still does.
func TestMinorLogsSkipSeverityRules(t *testing.T) {
	now := time.Now()
	cleared := syslog.Parse("<186>Dec  4 10:00:00 2026 SW %%10DEV/2/BOARD_ALARM_CLEAR: Board alarm cleared. (PhysicalIndex=140, ErrorCode=441002, Reason=FPGA load failed.)", "10.0.0.1", now)
	config := syslog.Parse("<187>Dec  4 10:00:00 2026 SW %%10QOS/3/QOS_IFA_CONFIG_FAIL: -Slot=2; Failed to configure the device ID.", "10.0.0.1", now)
	chip := syslog.Parse("<187>Dec  4 10:00:00 sw01 ASIC 0 parity error detected", "10.0.0.1", now)
	fault := syslog.Parse("<186>Dec  4 10:00:00 2026 SW %%10DEV/2/BOARD_STATE_FAULT: Board state changed to Fault on slot 1, type is LSQ1FV48SA.", "10.0.0.1", now)

	bySeverity := Rule{MaxSeverity: ptr(3)}
	byLevelEvent := Rule{Events: []string{"error_or_above"}}
	for name, m := range map[string]syslog.Message{"cleared": cleared, "config": config, "chip": chip} {
		if m.Light == "" {
			t.Fatalf("%s: not minor", name)
		}
		if bySeverity.hit(&m) || byLevelEvent.hit(&m) {
			t.Errorf("%s: a severity rule fired on a minor log", name)
		}
	}
	if !bySeverity.hit(&fault) || !byLevelEvent.hit(&fault) {
		t.Error("a real board fault must still fire severity rules")
	}
	if r := (Rule{Events: []string{"chip_fault"}}); !r.hit(&chip) {
		t.Error("a rule that names the unverified event must still fire")
	}
}
