package portmon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Regression tests for the transplanted batched PollPorts path, driven
// through the getFakeConn fake from portmon_test.go: chunking, deduplication,
// missing counters, mixed 64/32-bit fallback, and input validation.

var transplantTarget = &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161}

// fullValues answers oper-status and both 64-bit counters for n ports.
func transplantFullValues(n int) map[string][]byte {
	values := map[string][]byte{}
	for i := 1; i <= n; i++ {
		values[fmt.Sprintf("%s.%d", oidIfOperStatus, i)] = encodeInt(1)
		values[fmt.Sprintf("%s.%d", oidIfHCInOctets, i)] = encodeTLV(tagCounter64, []byte{0x04, 0x00})
		values[fmt.Sprintf("%s.%d", oidIfHCOutOctets, i)] = encodeTLV(tagCounter64, []byte{0x08, 0x00})
	}
	return values
}

func transplantTargets(n int) []PortRule {
	targets := make([]PortRule, 0, n)
	for i := 1; i <= n; i++ {
		targets = append(targets, PortRule{Index: i, Enabled: true})
	}
	return targets
}

// Fifteen ports fit one 45-OID PDU; the sixteenth spills into a second
// batched GET. No 32-bit fallback is needed when every counter answers.
func TestPollWithConnChunkingBoundary(t *testing.T) {
	for _, tc := range []struct {
		ports    int
		requests int
	}{
		{1, 1},
		{15, 1},
		{16, 2},
		{31, 3},
	} {
		fc := &getFakeConn{target: transplantTarget, values: transplantFullValues(tc.ports)}
		ports, err := pollWithConn(context.Background(), fc, transplantTarget, "public",
			transplantTargets(tc.ports), time.Second)
		if err != nil {
			t.Fatalf("%d ports: %v", tc.ports, err)
		}
		if fc.requests != tc.requests {
			t.Fatalf("%d ports: want %d batched requests, got %d", tc.ports, tc.requests, fc.requests)
		}
		if len(ports) != tc.ports {
			t.Fatalf("%d ports: got %d results", tc.ports, len(ports))
		}
		for i, p := range ports {
			if p.Index != i+1 || p.OperStatus != 1 || p.InOctets != 1024 || p.OutOctets != 2048 ||
				!p.Counter64 || !p.InCounter64 || !p.OutCounter64 || p.NoIn || p.NoOut {
				t.Fatalf("%d ports: port %d mismatch: %+v", tc.ports, i+1, p)
			}
		}
	}
}

// Duplicate and non-positive target indexes are dropped before querying, the
// result is sorted by index, and configured name/alias/speed are carried
// through (with the ifN default name when unset).
func TestPollWithConnDedupesSortsAndCarriesConfig(t *testing.T) {
	fc := &getFakeConn{target: transplantTarget, values: transplantFullValues(3)}
	targets := []PortRule{
		{Index: 3, Name: "Gi0/3", Alias: "uplink", SpeedMbps: 10000, Enabled: true},
		{Index: 0, Enabled: true},
		{Index: -2, Enabled: true},
		{Index: 1, Enabled: true},
		{Index: 3, Name: "duplicate-must-not-win", Enabled: true},
		{Index: 2, Name: "Gi0/2", Enabled: true},
	}
	ports, err := pollWithConn(context.Background(), fc, transplantTarget, "public", targets, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if fc.requests != 1 {
		t.Fatalf("deduped targets must fit one request, got %d", fc.requests)
	}
	if len(ports) != 3 || ports[0].Index != 1 || ports[1].Index != 2 || ports[2].Index != 3 {
		t.Fatalf("results must be the 3 unique ports sorted: %+v", ports)
	}
	if ports[0].Name != "if1" {
		t.Fatalf("unset name must default to ifN: %+v", ports[0])
	}
	if ports[2].Name != "Gi0/3" || ports[2].Alias != "uplink" || ports[2].SpeedMbps != 10000 {
		t.Fatalf("first target wins and config carries through: %+v", ports[2])
	}
}

// A device answering nothing usable still returns the port, marked NoIn /
// NoOut with unknown oper status, after one batched 32-bit fallback attempt.
func TestPollWithConnAllCountersMissing(t *testing.T) {
	fc := &getFakeConn{target: transplantTarget, values: map[string][]byte{}}
	ports, err := pollWithConn(context.Background(), fc, transplantTarget, "public",
		[]PortRule{{Index: 7, Enabled: true}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if fc.requests != 2 {
		t.Fatalf("want batch + one fallback request, got %d", fc.requests)
	}
	if len(ports) != 1 || ports[0].Index != 7 || ports[0].OperStatus != 0 ||
		!ports[0].NoIn || !ports[0].NoOut || ports[0].Counter64 ||
		ports[0].InOctets != 0 || ports[0].OutOctets != 0 {
		t.Fatalf("missing counters must be marked, not invented: %+v", ports)
	}
}

// The fallback is per direction: a port with only the inbound 64-bit counter
// falls back for outbound only, and the flags say which width each used.
func TestPollWithConnMixedCounterWidths(t *testing.T) {
	fc := &getFakeConn{target: transplantTarget, values: map[string][]byte{
		oidIfOperStatus + ".1": encodeInt(1),
		oidIfHCInOctets + ".1": encodeTLV(tagCounter64, []byte{0x04, 0x00}), // 1024
		// No HC outbound: the 32-bit counter answers instead.
		oidIfOutOctets + ".1":  encodeTLV(tagCounter32, []byte{0x20, 0x00}), // 8192
		oidIfOperStatus + ".2": encodeInt(2),
		// Port 2 is the mirror image.
		oidIfInOctets + ".2":    encodeTLV(tagCounter32, []byte{0x10, 0x00}), // 4096
		oidIfHCOutOctets + ".2": encodeTLV(tagCounter64, []byte{0x08, 0x00}), // 2048
	}}
	ports, err := pollWithConn(context.Background(), fc, transplantTarget, "public",
		transplantTargets(2), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if fc.requests != 2 {
		t.Fatalf("both fallbacks share one batched request, got %d requests", fc.requests)
	}
	p1, p2 := ports[0], ports[1]
	if p1.InOctets != 1024 || !p1.InCounter64 || p1.OutOctets != 8192 || p1.OutCounter64 ||
		!p1.Counter64 || p1.NoIn || p1.NoOut {
		t.Fatalf("port 1 mixed widths mismatch: %+v", p1)
	}
	if p2.InOctets != 4096 || p2.InCounter64 || p2.OutOctets != 2048 || !p2.OutCounter64 ||
		!p2.Counter64 || p2.NoIn || p2.NoOut || p2.OperStatus != 2 {
		t.Fatalf("port 2 mixed widths mismatch: %+v", p2)
	}
}

// Out-of-range oper-status values are ignored (status stays unknown) without
// losing the counters that did answer.
func TestPollWithConnBadOperStatusIgnored(t *testing.T) {
	fc := &getFakeConn{target: transplantTarget, values: map[string][]byte{
		oidIfOperStatus + ".1":  encodeInt(9),
		oidIfHCInOctets + ".1":  encodeTLV(tagCounter64, []byte{0x04, 0x00}),
		oidIfHCOutOctets + ".1": encodeTLV(tagCounter64, []byte{0x08, 0x00}),
		oidIfOperStatus + ".2":  encodeInt(0),
		oidIfHCInOctets + ".2":  encodeTLV(tagCounter64, []byte{0x04, 0x00}),
		oidIfHCOutOctets + ".2": encodeTLV(tagCounter64, []byte{0x08, 0x00}),
		oidIfOperStatus + ".3":  encodeInt(7),
		oidIfHCInOctets + ".3":  encodeTLV(tagCounter64, []byte{0x04, 0x00}),
		oidIfHCOutOctets + ".3": encodeTLV(tagCounter64, []byte{0x08, 0x00}),
	}}
	ports, err := pollWithConn(context.Background(), fc, transplantTarget, "public",
		transplantTargets(3), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ports[0].OperStatus != 0 || ports[1].OperStatus != 0 || ports[2].OperStatus != 7 {
		t.Fatalf("oper status must be clamped to unknown outside 1..7: %+v", ports)
	}
	for _, p := range ports {
		if p.InOctets != 1024 || p.OutOctets != 2048 || p.NoIn || p.NoOut {
			t.Fatalf("counters must survive a bad oper status: %+v", p)
		}
	}
}

// A cancelled context stops the poll before any request is written.
func TestPollWithConnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fc := &getFakeConn{target: transplantTarget, values: transplantFullValues(1)}
	if _, err := pollWithConn(ctx, fc, transplantTarget, "public",
		transplantTargets(1), time.Second); err == nil {
		t.Fatal("cancelled context must error")
	}
	if fc.requests != 0 {
		t.Fatalf("no request may be written after cancellation, got %d", fc.requests)
	}
}

// PollPorts validates its inputs before touching the network: no targets is
// a quiet no-op, too many targets / bad address / bad community are errors.
func TestPollPortsValidation(t *testing.T) {
	ctx := context.Background()
	ports, err := PollPorts(ctx, "10.0.0.1", "public", nil, time.Second)
	if err != nil || ports != nil {
		t.Fatalf("no targets must be a no-op: %v %+v", err, ports)
	}
	if _, err := PollPorts(ctx, "10.0.0.1", "public",
		transplantTargets(maxPorts+1), time.Second); err == nil {
		t.Fatal("more than maxPorts targets must error")
	}
	for _, addr := range []string{"", "  ", "http://10.0.0.1", "10.0.0.1 161", "10.0.0.1/24"} {
		if _, err := PollPorts(ctx, addr, "public", transplantTargets(1), time.Second); err == nil {
			t.Errorf("bad address %q must error", addr)
		}
	}
	for _, community := range []string{"bad\x01community", strings.Repeat("c", maxCommunityLen+1)} {
		if _, err := PollPorts(ctx, "10.0.0.1", community, transplantTargets(1), time.Second); err == nil {
			t.Errorf("bad community %q must error", community)
		}
	}
}

// The multi-GET builder rejects a malformed OID instead of emitting a broken
// packet, and an empty batch is a no-op.
func TestSNMPGetBatchBuilderEdges(t *testing.T) {
	if _, err := buildSNMPMultiGetRequest(1, "public", []string{"not.an.oid"}); err == nil {
		t.Fatal("a malformed OID must error")
	}
	pkt, err := buildSNMPMultiGetRequest(42, "public", []string{oidIfOperStatus + ".1"})
	if err != nil || len(pkt) == 0 {
		t.Fatalf("valid multi-GET must build: %v", err)
	}
	fc := &getFakeConn{target: transplantTarget, values: map[string][]byte{}}
	vbs, err := snmpGetBatch(context.Background(), fc, transplantTarget, "public", nil, time.Second)
	if err != nil || vbs != nil || fc.requests != 0 {
		t.Fatalf("empty batch must not write: vbs=%v err=%v requests=%d", vbs, err, fc.requests)
	}
}
