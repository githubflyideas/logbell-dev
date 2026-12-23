package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// TestQueryAtScale measures history query time on a large DB. Not run by default (takes tens of seconds):
//
//	LOGBELL_SCALE_ROWS=500000 go test ./internal/store -run QueryAtScale -v -timeout 30m
//
// Every query must return within limit seconds, preventing regressions like "zero-hit query scans the whole table".
func TestQueryAtScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("LOGBELL_SCALE_ROWS"))
	if n == 0 {
		t.Skip("set LOGBELL_SCALE_ROWS to run")
	}
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := time.Now().Add(-48 * time.Hour)
	lines := []string{
		"<187>Dec  4 10:00:00 core-sw%d %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to down",
		"<189>Dec  4 10:00:00 core-sw%d %%SYS-5-CONFIG_I: Configured from console by admin on vty%d",
		"<190>Dec  4 10:00:00 core-sw%d %%LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan%d, changed state to up",
	}
	for i := 0; i < n; i++ {
		m := syslog.Parse(fmt.Sprintf(lines[i%len(lines)], i%200, i%48), "10.0.0.1", base.Add(time.Duration(i)*time.Second/4))
		s.Add(m)
		if i%5000 == 4999 {
			s.Flush()
		}
	}
	s.Flush()
	t.Logf("%d rows stored, dropped %d", n, s.Dropped())
	ctx := context.Background()
	cases := []struct {
		name string
		q    LogQuery
	}{
		{"no filter", LogQuery{MaxSev: -1}},
		{"common word GigabitEthernet", LogQuery{MaxSev: -1, Text: "GigabitEthernet"}},
		{"common words changed state", LogQuery{MaxSev: -1, Text: "changed state"}},
		{"rare word", LogQuery{MaxSev: -1, Text: "vty16"}},
		{"keyword with no hit", LogQuery{MaxSev: -1, Text: "no-such-text-anywhere"}},
		{"event port_down (hits)", LogQuery{MaxSev: -1, Event: "port_down"}},
		{"event bgp_down (no hits)", LogQuery{MaxSev: -1, Event: "bgp_down"}},
		{"device filter", LogQuery{MaxSev: -1, Host: "core-sw7"}},
		{"keyword+event+device", LogQuery{MaxSev: -1, Text: "Gigabit", Event: "port_down", Host: "core-sw3"}},
		{"keyword+time window", LogQuery{MaxSev: -1, Text: "GigabitEthernet", From: base.Add(time.Hour), To: base.Add(2 * time.Hour)}},
	}
	for _, c := range cases {
		t0 := time.Now()
		rows, err := s.QueryLogs(ctx, c.q)
		d := time.Since(t0)
		t.Logf("%-28s %6d rows  %v", c.name, len(rows), d.Round(time.Millisecond))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if d > 3*time.Second {
			t.Errorf("%s took %v, must be within 3 seconds", c.name, d)
		}
	}
}
