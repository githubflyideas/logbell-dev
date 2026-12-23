package portmon

import (
	"context"
	"fmt"
	"net"
	"sort"
	"testing"
	"time"
)

// bigAgent simulates a large chassis switch SNMP agent (300 interfaces)
// without UDP. Knobs reproduce the ways real agents behave under load:
// tooBig for oversized PDUs, dropped datagrams, slow replies, and a hard
// failure for a subset of interfaces.
type bigAgent struct {
	target  net.Addr
	vars    []mockVar          // sorted by OID, for walks
	values  map[string]mockVar // exact OID, for GET
	delay   time.Duration      // per-request agent latency
	maxGet  int                // GET with more varbinds than this -> tooBig (0 = unlimited)
	maxBulk int                // GETBULK max-repetitions above this -> tooBig (0 = unlimited)
	drop    int                // drop (time out) the first N requests
	failIdx int                // GETs touching an interface index above this time out (0 = off)
	want    string             // if set, requests with another community get no reply (real agents drop them silently)

	requests int
	last     []byte
	deadline time.Time
	dropped  bool
}

type agentTimeout struct{}

func (agentTimeout) Error() string   { return "i/o timeout" }
func (agentTimeout) Timeout() bool   { return true }
func (agentTimeout) Temporary() bool { return true }

func newBigAgent(ports int) *bigAgent {
	a := &bigAgent{
		target: &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161},
		values: map[string]mockVar{},
	}
	add := func(oid string, tag byte, s string, u uint64) {
		v := mockVar{oid: oid, tag: tag, sVal: s, uVal: u}
		a.vars = append(a.vars, v)
		a.values[oid] = v
	}
	for i := 1; i <= ports; i++ {
		idx := fmt.Sprintf(".%d", i)
		add(oidIfDescr+idx, tagOctetString, fmt.Sprintf("GigabitEthernet%d/0/%d", i/48, i%48), 0)
		add(oidIfName+idx, tagOctetString, fmt.Sprintf("GE%d/0/%d", i/48, i%48), 0)
		add(oidIfAlias+idx, tagOctetString, fmt.Sprintf("to-access-%d", i), 0)
		add(oidIfOperStatus+idx, tagInteger, "", 1)
		add(oidIfHighSpeed+idx, tagGauge32, "", 1000)
		add(oidIfHCInOctets+idx, tagCounter64, "", uint64(i)*1_000_000)
		add(oidIfHCOutOctets+idx, tagCounter64, "", uint64(i)*2_000_000)
	}
	sort.Slice(a.vars, func(i, j int) bool { return compareOID(a.vars[i].oid, a.vars[j].oid) < 0 })
	return a
}

func (a *bigAgent) WriteTo(p []byte, _ net.Addr) (int, error) {
	a.requests++
	a.last = append([]byte{}, p...)
	a.dropped = false
	if a.drop > 0 {
		a.drop--
		a.dropped = true
	}
	return len(p), nil
}

func (a *bigAgent) ReadFrom(b []byte) (int, net.Addr, error) {
	if a.delay > 0 {
		wait := a.delay
		if !a.deadline.IsZero() {
			if until := time.Until(a.deadline); until < wait {
				time.Sleep(max(until, 0))
				return 0, nil, agentTimeout{}
			}
		}
		time.Sleep(wait)
	}
	if a.dropped {
		return 0, nil, agentTimeout{}
	}
	_, msg, _, err := readTLV(a.last)
	if err != nil {
		return 0, nil, err
	}
	_, ver, rest, _ := readTLV(msg)
	_, comm, rest, _ := readTLV(rest)
	if a.want != "" && string(comm) != a.want {
		return 0, nil, agentTimeout{} // wrong community: agent silently drops
	}
	pduTag, pdu, _, _ := readTLV(rest)
	_, reqID, rest, _ := readTLV(pdu)
	_, _, rest, _ = readTLV(rest) // error-status / non-repeaters
	_, f3, rest, _ := readTLV(rest)
	_, vbList, _, _ := readTLV(rest)
	var reqOIDs []string
	for len(vbList) > 0 {
		var vbBody []byte
		_, vbBody, vbList, err = readTLV(vbList)
		if err != nil {
			return 0, nil, err
		}
		_, oidB, _, _ := readTLV(vbBody)
		oidStr, err := decodeOID(oidB)
		if err != nil {
			return 0, nil, err
		}
		reqOIDs = append(reqOIDs, oidStr)
	}

	errStatus := int64(0)
	var respVBs []byte
	switch pduTag {
	case tagGetRequest:
		if a.maxGet > 0 && len(reqOIDs) > a.maxGet {
			errStatus = 1 // tooBig
			break
		}
		if a.failIdx > 0 {
			for _, oid := range reqOIDs {
				for _, root := range []string{oidIfOperStatus, oidIfHCInOctets, oidIfHCOutOctets} {
					if idx, ok := suffixIndex(oid, root); ok && idx > a.failIdx {
						return 0, nil, agentTimeout{}
					}
				}
			}
		}
		for _, oid := range reqOIDs {
			if v, ok := a.values[oid]; ok {
				respVBs = append(respVBs, encodeMockVB(v)...)
			} else {
				eo, _ := encodeOID(oid)
				respVBs = append(respVBs, encodeTLV(tagSequence, append(eo, encodeTLV(tagNoSuchInst, nil)...))...)
			}
		}
	case tagGetBulk, tagGetNext:
		rep := 1
		if pduTag == tagGetBulk {
			rep = int(decodeInt(f3))
			if a.maxBulk > 0 && rep > a.maxBulk {
				errStatus = 1 // tooBig: response would not fit
				break
			}
		}
		found := 0
		for _, v := range a.vars {
			if compareOID(v.oid, reqOIDs[0]) > 0 {
				respVBs = append(respVBs, encodeMockVB(v)...)
				if found++; found >= rep {
					break
				}
			}
		}
		if found == 0 {
			eo, _ := encodeOID(reqOIDs[0])
			respVBs = append(respVBs, encodeTLV(tagSequence, append(eo, encodeTLV(tagEndOfMib, nil)...))...)
		}
	}

	rPDU := append(encodeTLV(tagInteger, reqID), encodeInt(errStatus)...)
	rPDU = append(rPDU, encodeInt(0)...)
	rPDU = append(rPDU, encodeTLV(tagSequence, respVBs)...)
	rMsg := append(encodeTLV(tagInteger, ver), encodeTLV(tagOctetString, comm)...)
	rMsg = append(rMsg, encodeTLV(tagGetResponse, rPDU)...)
	return copy(b, encodeTLV(tagSequence, rMsg)), a.target, nil
}

func (a *bigAgent) Close() error                  { return nil }
func (a *bigAgent) LocalAddr() net.Addr           { return a.target }
func (a *bigAgent) SetDeadline(t time.Time) error { a.deadline = t; return nil }
func (a *bigAgent) SetReadDeadline(t time.Time) error {
	a.deadline = t
	return nil
}
func (a *bigAgent) SetWriteDeadline(time.Time) error { return nil }

// A 300-interface chassis: discovery walks every table and polling queries
// every enabled port. Both must return complete counter data.
func TestLargeSwitch300DiscoveryAndPoll(t *testing.T) {
	a := newBigAgent(300)
	start := time.Now()
	ports, err := discoverWithConn(context.Background(), a, a.target, "10.0.0.1:161", "public", 3*time.Second)
	if err != nil {
		t.Fatalf("discover 300: %v", err)
	}
	t.Logf("discovery: %d requests in %v", a.requests, time.Since(start))
	if len(ports) != 300 {
		t.Fatalf("want 300 ports, got %d", len(ports))
	}
	for _, p := range ports {
		if p.OperStatus != 1 || p.SpeedMbps != 1000 || p.Name == "" || p.Alias == "" ||
			p.NoIn || p.NoOut || p.InOctets != uint64(p.Index)*1_000_000 || p.OutOctets != uint64(p.Index)*2_000_000 {
			t.Fatalf("incomplete discovery data: %+v", p)
		}
	}

	a2 := newBigAgent(300)
	start = time.Now()
	polled, err := pollWithConn(context.Background(), a2, a2.target, "public",
		transplantTargets(300), 3*time.Second)
	if err != nil {
		t.Fatalf("poll 300: %v", err)
	}
	t.Logf("poll all 300 enabled: %d requests in %v", a2.requests, time.Since(start))
	if len(polled) != 300 {
		t.Fatalf("want 300 polled, got %d", len(polled))
	}
	for _, p := range polled {
		if p.OperStatus != 1 || p.NoIn || p.NoOut ||
			p.InOctets != uint64(p.Index)*1_000_000 || p.OutOctets != uint64(p.Index)*2_000_000 {
			t.Fatalf("incomplete poll data: %+v", p)
		}
	}
}

// Strict agents cap the PDU size: a 45-varbind GET or a 25-repetition
// GETBULK comes back tooBig. The client must shrink and still get the data
// instead of reporting the whole device as having no traffic data.
func TestLargeSwitchTooBigShrinks(t *testing.T) {
	a := newBigAgent(300)
	a.maxGet = 15
	a.maxBulk = 10
	ports, err := discoverWithConn(context.Background(), a, a.target, "10.0.0.1:161", "public", 3*time.Second)
	if err != nil {
		t.Fatalf("discover with tooBig agent: %v", err)
	}
	if len(ports) != 300 {
		t.Fatalf("want 300 ports, got %d", len(ports))
	}
	for _, p := range ports {
		if p.NoIn || p.NoOut || p.OperStatus != 1 {
			t.Fatalf("tooBig discovery lost data: %+v", p)
		}
	}
	t.Logf("tooBig discovery: %d requests", a.requests)

	a2 := newBigAgent(300)
	a2.maxGet = 15
	polled, err := pollWithConn(context.Background(), a2, a2.target, "public",
		transplantTargets(300), 3*time.Second)
	if err != nil {
		t.Fatalf("poll with tooBig agent: %v", err)
	}
	for _, p := range polled {
		if p.NoIn || p.NoOut || p.OperStatus != 1 {
			t.Fatalf("tooBig poll lost data: %+v", p)
		}
	}
	t.Logf("tooBig poll: %d requests", a2.requests)
}

// UDP datagrams get lost, especially to a busy chassis agent. One dropped
// request must not zero out the whole device for that cycle.
func TestLargeSwitchDroppedDatagrams(t *testing.T) {
	a := newBigAgent(300)
	a.drop = 3
	polled, err := pollWithConn(context.Background(), a, a.target, "public",
		transplantTargets(300), 3*time.Second)
	if err != nil {
		t.Fatalf("poll with dropped datagrams: %v", err)
	}
	for _, p := range polled {
		if p.NoIn || p.NoOut {
			t.Fatalf("dropped datagram lost data: %+v", p)
		}
	}

	a2 := newBigAgent(300)
	a2.drop = 2
	ports, err := discoverWithConn(context.Background(), a2, a2.target, "10.0.0.1:161", "public", 3*time.Second)
	if err != nil {
		t.Fatalf("discover with dropped datagrams: %v", err)
	}
	if len(ports) != 300 {
		t.Fatalf("want 300 ports, got %d", len(ports))
	}
	for _, p := range ports {
		if p.NoIn || p.NoOut {
			t.Fatalf("dropped datagram lost discovery data: %+v", p)
		}
	}
}

// If part of the chassis stops answering, the ports that did answer keep
// their data and the rest are marked missing; one bad chunk must not
// discard the whole poll.
func TestLargeSwitchPartialFailureKeepsData(t *testing.T) {
	a := newBigAgent(300)
	a.failIdx = 250
	polled, err := pollWithConn(context.Background(), a, a.target, "public",
		transplantTargets(300), 3*time.Second)
	if err != nil {
		t.Fatalf("partial poll must not error the whole device: %v", err)
	}
	if len(polled) != 300 {
		t.Fatalf("want 300 results, got %d", len(polled))
	}
	for _, p := range polled {
		if p.Index <= 250 && (p.NoIn || p.NoOut || p.OperStatus != 1) {
			t.Fatalf("answered port lost data: %+v", p)
		}
		if p.Index > 250 && !p.NoIn && !p.NoOut {
			t.Fatalf("unanswered port invented data: %+v", p)
		}
	}
	t.Logf("partial poll: %d requests", a.requests)
}

// A slow chassis agent (SNMP is low priority on the control plane) still
// completes discovery; counters are fetched before cosmetic tables so a
// tight overall deadline cannot cut the traffic data first.
func TestLargeSwitchSlowAgent(t *testing.T) {
	a := newBigAgent(300)
	a.delay = 10 * time.Millisecond
	start := time.Now()
	ports, err := discoverWithConn(context.Background(), a, a.target, "10.0.0.1:161", "public", 3*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("slow discover: %v", err)
	}
	t.Logf("slow agent (10ms/req): %d requests in %v", a.requests, elapsed)
	if len(ports) != 300 {
		t.Fatalf("want 300 ports, got %d", len(ports))
	}
	for _, p := range ports {
		if p.NoIn || p.NoOut {
			t.Fatalf("slow agent lost counters: %+v", p)
		}
	}
}

// A dead agent (wrong community looks exactly like this) must fail in a
// bounded number of requests, not probe every chunk size forever.
func TestLargeSwitchDeadAgentBounded(t *testing.T) {
	a := newBigAgent(300)
	a.drop = 1 << 30
	if _, err := pollWithConn(context.Background(), a, a.target, "public",
		transplantTargets(300), time.Second); err == nil {
		t.Fatal("dead agent poll must error")
	}
	t.Logf("dead poll: %d requests", a.requests)
	if a.requests > 12 {
		t.Fatalf("dead agent probed %d times, want bounded", a.requests)
	}
	a2 := newBigAgent(300)
	a2.drop = 1 << 30
	if _, err := discoverWithConn(context.Background(), a2, a2.target, "10.0.0.1:161", "public", time.Second); err == nil {
		t.Fatal("dead agent discovery must error")
	}
	t.Logf("dead discovery: %d requests", a2.requests)
	if a2.requests > 8 {
		t.Fatalf("dead agent discovery probed %d times, want bounded", a2.requests)
	}
}
