package portmon

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

type mockVar struct {
	oid  string
	tag  byte
	sVal string
	uVal uint64
}

func startMockSNMP(t *testing.T, vars []mockVar) string {
	t.Helper()
	sort.Slice(vars, func(i, j int) bool { return compareOID(vars[i].oid, vars[j].oid) < 0 })

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, msg, _, err := readTLV(buf[:n])
			if err != nil {
				continue
			}
			_, ver, rest, _ := readTLV(msg)
			_, comm, rest, _ := readTLV(rest)
			pduTag, pdu, _, _ := readTLV(rest)
			_, reqID, rest, _ := readTLV(pdu)
			_, _, rest, _ = readTLV(rest)       // non-repeaters
			_, maxRep, rest, _ := readTLV(rest) // max-repetitions
			_, vbList, _, _ := readTLV(rest)
			_, firstVB, _, _ := readTLV(vbList)
			_, oidBytes, _, _ := readTLV(firstVB)
			reqOID, _ := decodeOID(oidBytes)

			rep := 1
			if pduTag == tagGetBulk {
				if r := int(decodeInt(maxRep)); r > 0 && r < 50 {
					rep = r
				}
			}

			var respVBs []byte
			found := 0
			for _, v := range vars {
				if compareOID(v.oid, reqOID) > 0 {
					respVBs = append(respVBs, encodeMockVB(v)...)
					found++
					if found >= rep {
						break
					}
				}
			}
			if found == 0 {
				eo, _ := encodeOID(reqOID)
				respVBs = append(respVBs, encodeTLV(tagSequence, append(eo, encodeTLV(tagEndOfMib, nil)...))...)
			}
			var rPDU []byte
			rPDU = append(rPDU, encodeTLV(tagInteger, reqID)...)
			rPDU = append(rPDU, encodeInt(0)...)
			rPDU = append(rPDU, encodeInt(0)...)
			rPDU = append(rPDU, encodeTLV(tagSequence, respVBs)...)
			var rMsg []byte
			rMsg = append(rMsg, encodeTLV(tagInteger, ver)...)
			rMsg = append(rMsg, encodeTLV(tagOctetString, comm)...)
			rMsg = append(rMsg, encodeTLV(tagGetResponse, rPDU)...)
			_, _ = pc.WriteTo(encodeTLV(tagSequence, rMsg), addr)
		}
	}()
	return pc.LocalAddr().String()
}

func compareOID(a, b string) int {
	pa, _ := parseOID(a)
	pb, _ := parseOID(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func encodeUint(tag byte, v uint64) []byte {
	var buf [9]byte
	i := len(buf)
	for {
		i--
		buf[i] = byte(v & 0xff)
		v >>= 8
		if v == 0 {
			break
		}
	}
	return encodeTLV(tag, buf[i:])
}

func encodeMockVB(v mockVar) []byte {
	eo, _ := encodeOID(v.oid)
	var val []byte
	switch v.tag {
	case tagOctetString:
		val = encodeTLV(tagOctetString, []byte(v.sVal))
	case tagInteger:
		val = encodeInt(int64(v.uVal))
	default:
		val = encodeUint(v.tag, v.uVal)
	}
	return encodeTLV(tagSequence, append(eo, val...))
}

func TestDiscoverPortsMockSNMP(t *testing.T) {
	addr := startMockSNMP(t, []mockVar{
		{oid: oidIfDescr + ".1", tag: tagOctetString, sVal: "GigabitEthernet0/0/1"},
		{oid: oidIfDescr + ".2", tag: tagOctetString, sVal: "XGigabitEthernet0/0/1"},
		{oid: oidIfName + ".1", tag: tagOctetString, sVal: "GE0/0/1"},
		{oid: oidIfName + ".2", tag: tagOctetString, sVal: "XGE0/0/1"},
		{oid: oidIfAlias + ".1", tag: tagOctetString, sVal: "to-access"},
		{oid: oidIfAlias + ".2", tag: tagOctetString, sVal: "core-uplink"},
		{oid: oidIfOperStatus + ".1", tag: tagInteger, uVal: 2},
		{oid: oidIfOperStatus + ".2", tag: tagInteger, uVal: 1},
		{oid: oidIfHighSpeed + ".1", tag: tagGauge32, uVal: 1000},
		{oid: oidIfHighSpeed + ".2", tag: tagGauge32, uVal: 10000},
		{oid: oidIfHCInOctets + ".1", tag: tagCounter64, uVal: 100},
		{oid: oidIfHCInOctets + ".2", tag: tagCounter64, uVal: 9876543210},
		{oid: oidIfHCOutOctets + ".1", tag: tagCounter64, uVal: 200},
		{oid: oidIfHCOutOctets + ".2", tag: tagCounter64, uVal: 1234567890},
	})
	ports, err := DiscoverPorts(context.Background(), addr, "public", 2*time.Second)
	if err != nil {
		t.Fatalf("DiscoverPorts failed: %v", err)
	}
	if len(ports) != 2 {
		t.Fatalf("expected 2 ports, got %d", len(ports))
	}
	if ports[1].Name != "XGE0/0/1" || ports[1].Alias != "core-uplink" || ports[1].SpeedMbps != 10000 || ports[1].OperStatus != 1 || !ports[1].Counter64 || ports[1].InOctets != 9876543210 {
		t.Fatalf("unexpected port[1]: %+v", ports[1])
	}
}

func TestSpikeDropThresholdsAndRecovery(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	d := DeviceConfig{
		ID: "sw1", Name: "core-1", Addr: "10.0.0.1:161", Community: "secret-comm",
		Enabled: true, IntervalSec: 60, Confirm: 2, DefaultMin: 50, DefaultUp: 50, DefaultDown: 50,
		Ports: []PortRule{{Index: 1, Name: "XGE0/0/1", Alias: "uplink", Enabled: true, MinMbps: 50, UpPct: 50, DownPct: 50}},
	}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	// Saving with masked community keeps original secret
	masked := d
	masked.Community = secretMask
	if err := m.Save([]DeviceConfig{masked}); err != nil {
		t.Fatal(err)
	}
	if got := m.ResolveCommunity("sw1", "", secretMask); got != "secret-comm" {
		t.Fatalf("expected preserved secret, got %q", got)
	}
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Community != secretMask {
		t.Fatalf("expected masked community in snapshot, got %+v", snap)
	}

	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	var inOctets uint64
	step := func(sec int, mbps float64) []rules.Alert {
		inOctets += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "XGE0/0/1", Alias: "uplink", OperStatus: 1, SpeedMbps: 10000, InOctets: inOctets, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}

	// Prime 1 initial + 3 baseline samples at 100 Mbps
	if al := step(0, 0); len(al) != 0 {
		t.Fatalf("unexpected alert on init: %+v", al)
	}
	for i := 1; i <= 3; i++ {
		if al := step(i*60, 100); len(al) != 0 {
			t.Fatalf("unexpected alert during baseline: %+v", al)
		}
	}
	// Single spike at 200 Mbps (+100%) should NOT alert yet (confirm=2)
	if al := step(4*60, 200); len(al) != 0 {
		t.Fatalf("unexpected alert on single spike: %+v", al)
	}
	// Second spike at 200 Mbps alerts
	al := step(5*60, 200)
	if len(al) != 1 || al[0].Rule != "Port traffic surge" || al[0].Recovered {
		t.Fatalf("expected spike alert, got %+v", al)
	}
	// Returning to 100 Mbps triggers recovery alert
	al = step(6*60, 100)
	if len(al) != 1 || !al[0].Recovered {
		t.Fatalf("expected recovery alert, got %+v", al)
	}
	// Low traffic jitter (1 -> 5 Mbps) below min_mbps=50 must NOT trigger
	dr2 := &deviceRuntime{ports: map[int]*portRuntime{}}
	var oct2 uint64
	step2 := func(sec int, mbps float64) []rules.Alert {
		oct2 += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr2, []PortInfo{{Index: 1, Name: "XGE0/0/1", OperStatus: 1, InOctets: oct2, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	step2(0, 0)
	for i := 1; i <= 3; i++ {
		step2(i*60, 2)
	}
	if al := step2(4*60, 20); len(al) != 0 {
		t.Fatalf("unexpected noise alert: %+v", al)
	}
	if al := step2(5*60, 20); len(al) != 0 {
		t.Fatalf("unexpected noise alert: %+v", al)
	}
}

func TestCounter32Wrap(t *testing.T) {
	// prev near MaxUint32, cur wrapped by 75 MB in 60s -> 10 Mbps
	prev := uint64(0xffffffff) - 10_000_000
	cur := uint64(64_999_999)
	got, ok := deltaMbps(prev, cur, false, 60)
	if !ok || got < 9.9 || got > 10.1 {
		t.Fatalf("expected ~10 Mbps across uint32 wrap, got %.2f (ok=%v)", got, ok)
	}
}

func TestAbsoluteThresholdAndPortTagInAlert(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	d := DeviceConfig{
		ID: "sw2", Name: "wan-gw", Addr: "10.0.0.2:161", Community: "public",
		Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{{
			Index: 1, Name: "XGE0/0/1", Alias: "ct-bgp", Tag: "ISP BGP uplink",
			Enabled: true, MinMbps: 100, UpPct: 0, DownPct: 0, AbsUp: 300, AbsDown: 250,
		}},
	}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC)
	var oct uint64
	step := func(sec int, mbps float64) []rules.Alert {
		oct += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "XGE0/0/1", Alias: "ct-bgp", OperStatus: 1, SpeedMbps: 10000, InOctets: oct, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	step(0, 0)
	for i := 1; i <= 3; i++ {
		step(i*60, 1000)
	}
	// +350 Mbps (+35%) triggers AbsUp=300 even though UpPct=0
	al := step(4*60, 1350)
	if len(al) != 1 || al[0].Rule != "Port traffic surge" {
		t.Fatalf("expected abs spike alert, got %+v", al)
	}
	if !containsAll(al[0].Message, "ISP BGP uplink", "ct-bgp", "absolute +300.0 Mbps") {
		t.Fatalf("alert message missing tag/abs details: %s", al[0].Message)
	}
	if len(al[0].Details) == 0 || al[0].Details[0] != "tag: ISP BGP uplink" {
		t.Fatalf("expected custom tag in Details, got %+v", al[0].Details)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

func TestValidateAddrAndCommunity(t *testing.T) {
	for _, bad := range []string{"", "http://10.0.0.1", "10.0.0.1:99999", "10.0.0.1:0", "a b", "10.0.0.1/path", ":161"} {
		if _, err := validateAddr(bad); err == nil {
			t.Errorf("validateAddr(%q) accepted", bad)
		}
	}
	for in, want := range map[string]string{"10.0.0.1": "10.0.0.1:161", "sw1:1161": "sw1:1161", "[::1]": "[::1]:161"} {
		got, err := validateAddr(in)
		if err != nil || got != want {
			t.Errorf("validateAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if err := validateCommunity(strings.Repeat("x", 256)); err == nil {
		t.Error("oversized community accepted")
	}
	if err := validateCommunity("a\x01b"); err == nil {
		t.Error("control-char community accepted")
	}
}

func TestValidateDevicesRejectsAbuse(t *testing.T) {
	base := DeviceConfig{ID: "a", Addr: "10.0.0.1", Ports: []PortRule{{Index: 1, Enabled: true}}}
	if err := validateDevices([]DeviceConfig{base}); err != nil {
		t.Fatal(err)
	}
	dup := base
	dup.Ports = []PortRule{{Index: 1}, {Index: 1}}
	if err := validateDevices([]DeviceConfig{dup}); err == nil {
		t.Error("duplicate port index accepted")
	}
	nan := base
	nan.Ports = []PortRule{{Index: 1, UpPct: math.NaN()}}
	if err := validateDevices([]DeviceConfig{nan}); err == nil {
		t.Error("NaN threshold accepted")
	}
}

func TestParseSNMPResponseRejectsMismatchAndGarbage(t *testing.T) {
	req, err := buildSNMPRequest(tagGetBulk, 42, "public", 25, oidIfDescr)
	if err != nil {
		t.Fatal(err)
	}
	// A request is not a response.
	if _, _, err := parseSNMPResponse(req, 42, "public"); err == nil {
		t.Error("request parsed as response")
	}
	for _, pkt := range [][]byte{{}, {0x30}, {0x30, 0x80, 1, 2}, {0x30, 0x03, 0x02, 0x01, 0x01}, make([]byte, 100)} {
		if _, _, err := parseSNMPResponse(pkt, 1, "public"); err == nil {
			t.Errorf("garbage %x accepted", pkt)
		}
	}
	if _, err := decodeOID([]byte{0x2b, 0x86}); err == nil {
		t.Error("truncated OID arc accepted")
	}
	if got := cleanString("a\x1b[31mb\n" + strings.Repeat("x", 300)); len(got) > maxStringLen || strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("cleanString not sanitized: %q", got)
	}
}

func FuzzParseSNMPResponse(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _, _ = parseSNMPResponse(pkt, 1, "public") // must never panic
	})
}

func TestSaveLoadRoundTripAndDropAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "portmon.json")
	m := New(path)
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "s3cret", Enabled: true,
		IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true, MinMbps: 10, DownPct: 50}}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m2 := New(path)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if got := m2.ResolveCommunity("sw1", "", ""); got != "s3cret" {
		t.Fatalf("community lost: %q", got)
	}
	if snap := m2.Snapshot(); len(snap) != 1 || snap[0].Community != secretMask || !snap[0].HasCommunity {
		t.Fatalf("snapshot: %+v", snap)
	}
	if err := m2.Save([]DeviceConfig{{Addr: "http://bad"}}); err == nil {
		t.Error("invalid addr saved")
	}
	// Drop: baseline 100 Mbps then 10 Mbps (-90%) fires once, recovery after.
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	var oct uint64
	step := func(sec int, mbps float64) []rules.Alert {
		oct += uint64(mbps * 1_000_000 / 8 * 60)
		return m2.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "GE1", OperStatus: 1, InOctets: oct, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	step(0, 0)
	for i := 1; i <= 3; i++ {
		step(i*60, 100)
	}
	al := step(4*60, 10)
	if len(al) != 1 || al[0].Rule != "Port traffic drop" || al[0].Source != "traffic" || al[0].Host != "core" {
		t.Fatalf("drop alert: %+v", al)
	}
	if al := step(5*60, 10); len(al) != 0 {
		t.Fatalf("repeat drop alert: %+v", al)
	}
	if al := step(6*60, 100); len(al) != 1 || !al[0].Recovered {
		t.Fatalf("recovery: %+v", al)
	}
	// Counter reset (reboot) is skipped, not a giant spike.
	if _, ok := deltaMbps(1<<40, 5, true, 60); ok {
		t.Error("counter64 reset accepted")
	}
}

// fakeConn answers SNMP requests from a fixed varbind table without UDP.
type fakeConn struct {
	vars   []mockVar
	target net.Addr
	last   []byte
}

func (f *fakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	_, msg, _, err := readTLV(f.last)
	if err != nil {
		return 0, nil, err
	}
	_, ver, rest, _ := readTLV(msg)
	_, comm, rest, _ := readTLV(rest)
	pduTag, pdu, _, _ := readTLV(rest)
	_, reqID, rest, _ := readTLV(pdu)
	_, _, rest, _ = readTLV(rest)
	_, maxRep, rest, _ := readTLV(rest)
	_, vbList, _, _ := readTLV(rest)
	var reqOIDs []string
	for len(vbList) > 0 {
		var vbBody []byte
		_, vbBody, vbList, _ = readTLV(vbList)
		_, oidBytes, _, _ := readTLV(vbBody)
		oidStr, _ := decodeOID(oidBytes)
		reqOIDs = append(reqOIDs, oidStr)
	}
	var respVBs []byte
	if pduTag == tagGetRequest {
		byOID := map[string]mockVar{}
		for _, v := range f.vars {
			byOID[v.oid] = v
		}
		for _, oid := range reqOIDs {
			if v, ok := byOID[oid]; ok {
				respVBs = append(respVBs, encodeMockVB(v)...)
			} else {
				eo, _ := encodeOID(oid)
				respVBs = append(respVBs, encodeTLV(tagSequence, append(eo, encodeTLV(tagNoSuchInst, nil)...))...)
			}
		}
	} else {
		reqOID := reqOIDs[0]
		rep := 1
		if pduTag == tagGetBulk {
			if r := int(decodeInt(maxRep)); r > 0 {
				rep = r
			}
		}
		found := 0
		for _, v := range f.vars {
			if compareOID(v.oid, reqOID) > 0 {
				respVBs = append(respVBs, encodeMockVB(v)...)
				if found++; found >= rep {
					break
				}
			}
		}
		if found == 0 {
			eo, _ := encodeOID(reqOID)
			respVBs = append(respVBs, encodeTLV(tagSequence, append(eo, encodeTLV(tagEndOfMib, nil)...))...)
		}
	}
	var rPDU []byte
	rPDU = append(rPDU, encodeTLV(tagInteger, reqID)...)
	rPDU = append(rPDU, encodeInt(0)...)
	rPDU = append(rPDU, encodeInt(0)...)
	rPDU = append(rPDU, encodeTLV(tagSequence, respVBs)...)
	var rMsg []byte
	rMsg = append(rMsg, encodeTLV(tagInteger, ver)...)
	rMsg = append(rMsg, encodeTLV(tagOctetString, comm)...)
	rMsg = append(rMsg, encodeTLV(tagGetResponse, rPDU)...)
	return copy(b, encodeTLV(tagSequence, rMsg)), f.target, nil
}
func (f *fakeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.last = append([]byte{}, p...)
	return len(p), nil
}
func (f *fakeConn) Close() error                     { return nil }
func (f *fakeConn) LocalAddr() net.Addr              { return f.target }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestWalkFakeConn(t *testing.T) {
	target := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161}
	vars := []mockVar{
		{oid: oidIfDescr + ".1", tag: tagOctetString, sVal: "GE1"},
		{oid: oidIfDescr + ".2", tag: tagOctetString, sVal: "GE2"},
		{oid: oidIfName + ".1", tag: tagOctetString, sVal: "Gi1"},
	}
	sort.Slice(vars, func(i, j int) bool { return compareOID(vars[i].oid, vars[j].oid) < 0 })
	fc := &fakeConn{vars: vars, target: target}
	vbs, err := walk(context.Background(), fc, target, "public", oidIfDescr, time.Second)
	if err != nil || len(vbs) != 2 || vbs[0].sVal != "GE1" {
		t.Fatalf("walk: %v %+v", err, vbs)
	}
	if _, err := DiscoverPorts(context.Background(), "http://bad", "public", time.Second); err == nil {
		t.Error("bad addr discovered")
	}
	if _, err := DiscoverPorts(context.Background(), "10.0.0.1", strings.Repeat("x", 300), time.Second); err == nil {
		t.Error("bad community discovered")
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, oid := range []string{"1.3.6.1.2.1.2.2.1.2", "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.6"} {
		enc, err := encodeOID(oid)
		if err != nil {
			t.Fatal(err)
		}
		_, val, _, err := readTLV(enc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeOID(val)
		if err != nil || got != oid {
			t.Fatalf("oid round trip %s -> %s (%v)", oid, got, err)
		}
	}
	if _, err := encodeOID("3.1.2"); err == nil {
		t.Error("invalid first arc encoded")
	}
	if _, err := parseOID(strings.Repeat("1.", 40) + "1"); err == nil {
		t.Error("overlong OID parsed")
	}
	d := DeviceConfig{Addr: "10.0.0.9", IntervalSec: 1, Confirm: 99, DefaultMin: -1}
	normalizeDevice(&d)
	if d.IntervalSec != 60 || d.Confirm != 20 || d.DefaultMin != 0 || d.ID != d.Addr || d.Name != d.Addr {
		t.Fatalf("normalize: %+v", d)
	}
	if median(nil) != 0 || median([]float64{3, 1, 2}) != 2 || median([]float64{1, 3}) != 2 {
		t.Error("median wrong")
	}
	if idx, ok := suffixIndex(oidIfDescr+".7", oidIfDescr); !ok || idx != 7 {
		t.Error("suffixIndex wrong")
	}
	if _, ok := suffixIndex(oidIfName+".7", oidIfDescr); ok {
		t.Error("suffixIndex cross-table")
	}
}

func TestDiscoverWithFakeConnFull(t *testing.T) {
	target := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161}
	vars := []mockVar{
		{oid: oidIfDescr + ".1", tag: tagOctetString, sVal: "GigabitEthernet0/0/1"},
		{oid: oidIfDescr + ".2", tag: tagOctetString, sVal: "XGigabitEthernet0/0/1"},
		{oid: oidIfName + ".1", tag: tagOctetString, sVal: "GE0/0/1"},
		{oid: oidIfName + ".2", tag: tagOctetString, sVal: "XGE0/0/1"},
		{oid: oidIfAlias + ".1", tag: tagOctetString, sVal: "to-access"},
		{oid: oidIfAlias + ".2", tag: tagOctetString, sVal: "core-uplink"},
		{oid: oidIfOperStatus + ".1", tag: tagInteger, uVal: 2},
		{oid: oidIfOperStatus + ".2", tag: tagInteger, uVal: 1},
		{oid: oidIfHighSpeed + ".1", tag: tagGauge32, uVal: 1000},
		{oid: oidIfHighSpeed + ".2", tag: tagGauge32, uVal: 10000},
		{oid: oidIfHCInOctets + ".1", tag: tagCounter64, uVal: 100},
		{oid: oidIfHCInOctets + ".2", tag: tagCounter64, uVal: 9876543210},
		{oid: oidIfHCOutOctets + ".1", tag: tagCounter64, uVal: 200},
		{oid: oidIfHCOutOctets + ".2", tag: tagCounter64, uVal: 1234567890},
	}
	sort.Slice(vars, func(i, j int) bool { return compareOID(vars[i].oid, vars[j].oid) < 0 })
	ports, err := discoverWithConn(context.Background(), &fakeConn{vars: vars, target: target}, target, "10.0.0.1:161", "public", time.Second)
	if err != nil || len(ports) != 2 || ports[1].Name != "XGE0/0/1" || !ports[1].Counter64 || ports[0].OperStatus != 2 {
		t.Fatalf("discover: %v %+v", err, ports)
	}
	// 32-bit fallback when HC counters are absent.
	vars32 := []mockVar{
		{oid: oidIfDescr + ".1", tag: tagOctetString, sVal: "GE1"},
		{oid: oidIfSpeed + ".1", tag: tagGauge32, uVal: 1000000000},
		{oid: oidIfInOctets + ".1", tag: tagCounter32, uVal: 111},
		{oid: oidIfOutOctets + ".1", tag: tagCounter32, uVal: 222},
	}
	sort.Slice(vars32, func(i, j int) bool { return compareOID(vars32[i].oid, vars32[j].oid) < 0 })
	ports, err = discoverWithConn(context.Background(), &fakeConn{vars: vars32, target: target}, target, "10.0.0.1:161", "public", time.Second)
	if err != nil || len(ports) != 1 || ports[0].Counter64 || ports[0].InOctets != 111 || ports[0].SpeedMbps != 1000 {
		t.Fatalf("discover32: %v %+v", err, ports)
	}
	// Empty agent is an error, not an empty success.
	if _, err := discoverWithConn(context.Background(), &fakeConn{target: target}, target, "10.0.0.1:161", "public", time.Second); err == nil {
		t.Error("empty discovery accepted")
	}
}

func TestMonitorLifecycleAndErrors(t *testing.T) {
	dir := t.TempDir()
	m := New(filepath.Join(dir, "missing.json"))
	m.timeout = 20 * time.Millisecond
	if err := m.Load(); err != nil {
		t.Fatalf("missing file load: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := writeTestFile(bad, "{not json"); err != nil {
		t.Fatal(err)
	}
	if err := New(bad).Load(); err == nil {
		t.Error("corrupt config loaded")
	}
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "127.0.0.1:9", Community: "public", Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true, MinMbps: 1, UpPct: 10}}}
	if err := m.Save([]DeviceConfig{d, d}); err == nil {
		t.Error("duplicate device ID saved")
	}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	if got := m.ResolveCommunity("sw1", "", "typed"); got != "typed" {
		t.Errorf("provided community ignored: %q", got)
	}
	if got := m.ResolveCommunity("nope", "", ""); got != "public" {
		t.Errorf("fallback community: %q", got)
	}
	// Polling an unreachable device records the error and, at Confirm=1,
	// raises exactly one unreachable alert (no repeat while it stays down).
	alerts := 0
	m.OnAlert = func(rules.Alert) { alerts++ }
	m.tick(context.Background(), time.Now())
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].LastError == "" || alerts != 1 {
		t.Fatalf("unreachable poll: %+v alerts=%d", snap, alerts)
	}
	m.tick(context.Background(), time.Now().Add(2*time.Minute))
	if alerts != 1 {
		t.Fatalf("unreachable alert repeated: alerts=%d", alerts)
	}
	// Disabled devices are not polled.
	d.Enabled = false
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.tick(context.Background(), time.Now().Add(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)
	cancel()
	time.Sleep(20 * time.Millisecond)
}

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

func TestIngestOutDirectionAndSkips(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	d := DeviceConfig{ID: "sw", Name: "core", Addr: "10.0.0.1", Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{
			{Index: 1, Name: "GE1", Enabled: true, MinMbps: 10, UpPct: 50},
			{Index: 2, Name: "GE2", Enabled: false, MinMbps: 10, UpPct: 50},
			{Index: 3, Name: "GE3", Enabled: true, MinMbps: 10, UpPct: 50},
		}}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)
	var outOct uint64
	step := func(sec int, mbps float64) []rules.Alert {
		outOct += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "GE1", OperStatus: 1, OutOctets: outOct, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	step(0, 0)
	for i := 1; i <= 3; i++ {
		step(i*60, 100)
	}
	al := step(4*60, 300)
	if len(al) != 1 || !strings.Contains(al[0].Message, "outbound") {
		t.Fatalf("out spike: %+v", al)
	}
	if dr.ports[2] != nil || dr.ports[3] != nil {
		t.Error("disabled/missing ports got runtime state")
	}
}

func TestEvalAbsDropAndBaselineProtection(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	d := DeviceConfig{ID: "sw", Name: "wan", Addr: "10.0.0.2", Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{{Index: 1, Name: "XGE1", Alias: "bgp", Tag: "main", Enabled: true, MinMbps: 100, AbsDown: 250}}}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 5, 0, 0, 0, time.UTC)
	var oct uint64
	step := func(sec int, mbps float64) []rules.Alert {
		oct += uint64(mbps * 1_000_000 / 8 * 60)
		return m.ingestLocked(d, dr, []PortInfo{{Index: 1, Name: "XGE1", Alias: "bgp", OperStatus: 1, SpeedMbps: 10000, InOctets: oct, Counter64: true}}, t0.Add(time.Duration(sec)*time.Second))
	}
	step(0, 0)
	for i := 1; i <= 3; i++ {
		if al := step(i*60, 1000); len(al) != 0 {
			t.Fatalf("baseline alert: %+v", al)
		}
	}
	al := step(4*60, 700) // -300 Mbps hits AbsDown=250
	if len(al) != 1 || al[0].Rule != "Port traffic drop" || !containsAll(al[0].Message, "main", "bgp", "absolute -250.0 Mbps") {
		t.Fatalf("abs drop: %+v", al)
	}
	// Baseline must not be poisoned by the drop sample.
	if base := dr.ports[1].in.lastBase; base != 1000 {
		t.Fatalf("baseline poisoned: %.2f", base)
	}
	if al := step(5*60, 1000); len(al) != 1 || !al[0].Recovered {
		t.Fatalf("recovery: %+v", al)
	}
	// A single normal sample after recovery re-enters the baseline window.
	if al := step(6*60, 1000); len(al) != 0 {
		t.Fatalf("post-recovery alert: %+v", al)
	}
}

func TestWalkRejectsSpoofedSourceAndStuckAgent(t *testing.T) {
	target := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161}
	other := &net.UDPAddr{IP: net.ParseIP("10.0.0.99"), Port: 161}
	vars := []mockVar{{oid: oidIfDescr + ".1", tag: tagOctetString, sVal: "GE1"}}
	// Replies from the wrong source are ignored; the walk then has no valid
	// reply and must not return the spoofed data. fakeConn always replies, so
	// use a conn that answers once from the wrong address, then errors.
	fc := &spoofConn{fakeConn: fakeConn{vars: vars, target: other}}
	vbs, err := walk(context.Background(), fc, target, "public", oidIfDescr, time.Second)
	if len(vbs) != 0 {
		t.Fatalf("spoofed varbinds accepted: %+v (err %v)", vbs, err)
	}
}

type spoofConn struct {
	fakeConn
	calls int
}

func (s *spoofConn) ReadFrom(b []byte) (int, net.Addr, error) {
	s.calls++
	if s.calls > 1 {
		return 0, nil, errors.New("timeout")
	}
	return s.fakeConn.ReadFrom(b)
}

func TestValidateDevicesTable(t *testing.T) {
	good := DeviceConfig{ID: "a", Name: "core", Addr: "10.0.0.1:161", Community: "public",
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true, MinMbps: 50, UpPct: 50, DownPct: 50}}}
	cases := []struct {
		name string
		mut  func(*DeviceConfig)
		ok   bool
	}{
		{"good", func(d *DeviceConfig) {}, true},
		{"hostname", func(d *DeviceConfig) { d.Addr = "core-sw1.example.com" }, true},
		{"ipv6", func(d *DeviceConfig) { d.Addr = "[2001:db8::1]:161" }, true},
		{"empty addr", func(d *DeviceConfig) { d.Addr = "" }, false},
		{"url addr", func(d *DeviceConfig) { d.Addr = "https://10.0.0.1" }, false},
		{"port zero", func(d *DeviceConfig) { d.Addr = "10.0.0.1:0" }, false},
		{"port huge", func(d *DeviceConfig) { d.Addr = "10.0.0.1:70000" }, false},
		{"long name", func(d *DeviceConfig) { d.Name = strings.Repeat("n", 200) }, false},
		{"long id", func(d *DeviceConfig) { d.ID = strings.Repeat("i", 200) }, false},
		{"long community", func(d *DeviceConfig) { d.Community = strings.Repeat("c", 300) }, false},
		{"negative default", func(d *DeviceConfig) { d.DefaultUp = -1 }, false},
		{"inf default", func(d *DeviceConfig) { d.DefaultMin = math.Inf(1) }, false},
		{"nan default", func(d *DeviceConfig) { d.DefaultDown = math.NaN() }, false},
		{"huge threshold", func(d *DeviceConfig) { d.Ports[0].AbsUp = 1e9 }, false},
		{"negative port pct", func(d *DeviceConfig) { d.Ports[0].DownPct = -5 }, false},
		{"zero index", func(d *DeviceConfig) { d.Ports[0].Index = 0 }, false},
		{"huge index", func(d *DeviceConfig) { d.Ports[0].Index = 2000000 }, false},
		{"long tag", func(d *DeviceConfig) { d.Ports[0].Tag = strings.Repeat("t", 200) }, false},
		{"long alias", func(d *DeviceConfig) { d.Ports[0].Alias = strings.Repeat("a", 300) }, false},
		{"no ports", func(d *DeviceConfig) { d.Ports = nil }, true},
		{"zero thresholds", func(d *DeviceConfig) { d.Ports[0].UpPct = 0; d.Ports[0].DownPct = 0 }, true},
	}
	for _, tc := range cases {
		d := good
		d.Ports = append([]PortRule{}, good.Ports...)
		tc.mut(&d)
		err := validateDevices([]DeviceConfig{d})
		if tc.ok && err != nil {
			t.Errorf("%s: rejected: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	many := make([]DeviceConfig, maxDevices+1)
	for i := range many {
		many[i] = good
	}
	if err := validateDevices(many); err == nil {
		t.Error("too many devices accepted")
	}
}

func TestBEREdgeCases(t *testing.T) {
	// Length encoding round trips at the short/long form boundary.
	for _, n := range []int{0, 1, 127, 128, 255, 256, 65535} {
		enc := encodeTLV(tagOctetString, make([]byte, n))
		tag, val, rest, err := readTLV(enc)
		if err != nil || tag != tagOctetString || len(val) != n || len(rest) != 0 {
			t.Errorf("length %d round trip: %v %d %d", n, err, len(val), len(rest))
		}
	}
	// Indefinite length and absurd lengths are rejected.
	for _, pkt := range [][]byte{
		{0x30, 0x80, 0x02, 0x01, 0x01},
		{0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		{0x30, 0x05, 0x02, 0x01},
		{0x30},
		{},
	} {
		if _, _, _, err := readTLV(pkt); err == nil {
			t.Errorf("bad TLV %x accepted", pkt)
		}
	}
	// Integer encoding is minimal two's complement.
	for v, want := range map[int64][]byte{
		0:    {0x02, 0x01, 0x00},
		127:  {0x02, 0x01, 0x7f},
		128:  {0x02, 0x02, 0x00, 0x80},
		-1:   {0x02, 0x01, 0xff},
		-128: {0x02, 0x01, 0x80},
	} {
		got := encodeInt(v)
		if len(got) != len(want) {
			t.Errorf("encodeInt(%d) = %x, want %x", v, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("encodeInt(%d) = %x, want %x", v, got, want)
				break
			}
		}
		if decodeInt(got[2:]) != v {
			t.Errorf("decodeInt round trip %d", v)
		}
	}
	// OID arcs above 127 use base-128 continuation.
	enc, err := encodeOID("1.3.6.1.4.1.99999.1")
	if err != nil {
		t.Fatal(err)
	}
	_, val, _, _ := readTLV(enc)
	if got, err := decodeOID(val); err != nil || got != "1.3.6.1.4.1.99999.1" {
		t.Errorf("big arc round trip: %s %v", got, err)
	}
	for _, bad := range []string{"", "1", "1.40.1", "a.b.c", "1.-2.3", "1..2"} {
		if _, err := encodeOID(bad); err == nil {
			t.Errorf("encodeOID(%q) accepted", bad)
		}
	}
	if compareOIDStr("1.3.6.1.2", "1.3.6.1.10") >= 0 {
		t.Error("OID compare must be numeric per arc, not lexical")
	}
	if compareOIDStr("1.3.6", "1.3.6") != 0 || compareOIDStr("1.3.6.1", "1.3.6") <= 0 {
		t.Error("OID compare prefix handling wrong")
	}
}

func TestDeltaMbpsEdges(t *testing.T) {
	cases := []struct {
		prev, cur uint64
		c64       bool
		dt        float64
		ok        bool
	}{
		{0, 0, true, 60, true},
		{100, 100, true, 60, true},
		{100, 50, true, 60, false}, // counter64 reset
		{100, 50, false, 60, true}, // counter32 wrap
		{0, 100, true, 0, false},   // no elapsed time
		{0, 100, true, -5, false},  // clock went backwards
		{1 << 62, 1 << 62, true, 1, true},
	}
	for _, tc := range cases {
		if _, ok := deltaMbps(tc.prev, tc.cur, tc.c64, tc.dt); ok != tc.ok {
			t.Errorf("deltaMbps(%d,%d,%v,%v) ok=%v want %v", tc.prev, tc.cur, tc.c64, tc.dt, ok, tc.ok)
		}
	}
	// 75 MB in 60 s is exactly 10 Mbps.
	if got, ok := deltaMbps(0, 75_000_000, true, 60); !ok || got != 10 {
		t.Errorf("rate math: %.2f %v", got, ok)
	}
}

func TestSnapshotLiveAndMasking(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Community: "s3cret", Enabled: true,
		IntervalSec: 60, Confirm: 2, Ports: []PortRule{{Index: 2, Name: "GE2", Enabled: true}, {Index: 1, Name: "GE1", Enabled: true}}}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.rt["sw1"] = &deviceRuntime{lastPoll: time.Now(), ports: map[int]*portRuntime{
		2: {status: PortStatus{Index: 2, Name: "GE2", InMbps: 5}},
		1: {status: PortStatus{Index: 1, Name: "GE1", InMbps: 9}},
	}}
	m.mu.Unlock()
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Community != secretMask || len(snap[0].Live) != 2 || snap[0].Live[0].Index != 1 {
		t.Fatalf("snapshot: %+v", snap)
	}
	// Saving the masked snapshot back keeps the real community.
	if err := m.Save([]DeviceConfig{snap[0].DeviceConfig}); err != nil {
		t.Fatal(err)
	}
	if got := m.ResolveCommunity("sw1", "", secretMask); got != "s3cret" {
		t.Fatalf("masked save lost community: %q", got)
	}
}

func TestCleanStringAndNormalizePorts(t *testing.T) {
	if got := cleanString("  GE0/0/1  "); got != "GE0/0/1" {
		t.Errorf("trim: %q", got)
	}
	if got := cleanString("a\x00b\x7fc"); got != "abc" {
		t.Errorf("control strip: %q", got)
	}
	if got := cleanString(strings.Repeat("x", 1000)); len(got) != maxStringLen {
		t.Errorf("cap: %d", len(got))
	}
	d := DeviceConfig{Addr: "10.0.0.1", Ports: []PortRule{
		{Index: 1, Tag: "  uplink  ", MinMbps: -1, UpPct: -2, DownPct: -3, AbsUp: -4, AbsDown: -5},
	}}
	normalizeDevice(&d)
	p := d.Ports[0]
	if p.Tag != "uplink" || p.MinMbps != 0 || p.UpPct != 0 || p.DownPct != 0 || p.AbsUp != 0 || p.AbsDown != 0 {
		t.Errorf("normalize ports: %+v", p)
	}
	if d.IntervalSec != 60 || d.Confirm != 2 {
		t.Errorf("normalize defaults: %+v", d)
	}
	d2 := DeviceConfig{Addr: "10.0.0.2", IntervalSec: 99999, Confirm: 0}
	normalizeDevice(&d2)
	if d2.IntervalSec != 3600 || d2.Confirm != 2 {
		t.Errorf("normalize clamps: %+v", d2)
	}
}

func TestMissingDirectionDoesNotSpike(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	d := DeviceConfig{
		ID:          "sw1",
		Name:        "SW-1",
		Addr:        "127.0.0.1:161",
		IntervalSec: 60,
		Confirm:     1,
		Enabled:     true,
		Ports: []PortRule{{
			Index:   1,
			Name:    "XGE0/0/1",
			Enabled: true,
			MinMbps: 10,
			UpPct:   50,
		}},
	}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	const step = uint64(60 * 100 * 1_000_000 / 8) // 100 Mbps over 60s
	for i := 0; i < 5; i++ {
		al := m.ingestLocked(d, dr, []PortInfo{{
			Index: 1, Name: "XGE0/0/1", OperStatus: 1,
			InOctets: uint64(i) * step, OutOctets: uint64(i) * step,
			Counter64: true, InCounter64: true, OutCounter64: true,
		}}, t0.Add(time.Duration(i*60)*time.Second))
		if len(al) != 0 {
			t.Fatalf("unexpected alert on warmup %d: %+v", i, al)
		}
	}
	// Missing outbound sample (NoOut: true, OutOctets: 0) must not overwrite lastOut.
	al := m.ingestLocked(d, dr, []PortInfo{{
		Index: 1, Name: "XGE0/0/1", OperStatus: 1,
		InOctets: 5 * step, OutOctets: 0,
		Counter64: true, InCounter64: true, OutCounter64: true, NoOut: true,
	}}, t0.Add(5*60*time.Second))
	if len(al) != 0 {
		t.Fatalf("unexpected alert on missing out sample: %+v", al)
	}
	if dr.ports[1].lastOut != 4*step {
		t.Fatalf("lastOut overwritten: got %d want %d", dr.ports[1].lastOut, 4*step)
	}
	// Next valid sample measures 100 Mbps over 120s (2*step): no false spike.
	al = m.ingestLocked(d, dr, []PortInfo{{
		Index: 1, Name: "XGE0/0/1", OperStatus: 1,
		InOctets: 6 * step, OutOctets: 6 * step,
		Counter64: true, InCounter64: true, OutCounter64: true,
	}}, t0.Add(6*60*time.Second))
	if len(al) != 0 {
		t.Fatalf("false spike after missing direction: %+v", al)
	}
}

func TestSaveDeletesRemovedDeviceRuntime(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	d := DeviceConfig{ID: "sw-old", Name: "Old", Addr: "127.0.0.1:161", Enabled: true}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.rt["sw-old"] = &deviceRuntime{ports: map[int]*portRuntime{}}
	m.mu.Unlock()
	if err := m.Save(nil); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, stillThere := m.rt["sw-old"]
	m.mu.Unlock()
	if stillThere {
		t.Fatal("expected deleted device runtime to be removed from m.rt")
	}
}

func TestSaveDeletesDeviceAndPortPersistsAcrossReload(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "portmon.json")
	m := New(cfgPath)
	d := DeviceConfig{
		ID: "sw1", Name: "Core", Addr: "127.0.0.1:161", Enabled: true,
		Ports: []PortRule{
			{Index: 1, Name: "Gi0/1", Enabled: true},
			{Index: 2, Name: "Gi0/2", Enabled: true},
		},
	}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.rt["sw1"] = &deviceRuntime{ports: map[int]*portRuntime{1: {}, 2: {}}}
	m.mu.Unlock()

	// Remove port 2, save, reload into a fresh Monitor.
	d.Ports = d.Ports[:1]
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, port2StillThere := m.rt["sw1"].ports[2]
	m.mu.Unlock()
	if port2StillThere {
		t.Fatal("removed port 2 runtime should be pruned on Save")
	}

	m2 := New(cfgPath)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	devs := m2.Snapshot()
	if len(devs) != 1 || len(devs[0].Ports) != 1 || devs[0].Ports[0].Index != 1 {
		t.Fatalf("reloaded devices mismatch: %+v", devs)
	}

	// Delete the device completely, save, reload: it must stay deleted.
	if err := m2.Save(nil); err != nil {
		t.Fatal(err)
	}
	m3 := New(cfgPath)
	if err := m3.Load(); err != nil {
		t.Fatal(err)
	}
	if got := m3.Snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 devices after delete+reload, got %+v", got)
	}
}

func TestPollPortsSingleBatchedGetRequest(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var reqCount atomic.Int32
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reqCount.Add(1)
			pkt := buf[:n]
			_, body, _, err := readTLV(pkt)
			if err != nil {
				continue
			}
			_, _, rest, err := readTLV(body) // version
			if err != nil {
				continue
			}
			_, commB, rest, err := readTLV(rest) // community
			if err != nil {
				continue
			}
			tag, pduBody, _, err := readTLV(rest) // PDU
			if err != nil || tag != tagGetRequest {
				continue
			}
			_, reqIDB, prest, err := readTLV(pduBody) // reqID
			if err != nil {
				continue
			}
			reqID := decodeInt(reqIDB)
			_, _, prest, err = readTLV(prest) // errStatus
			if err != nil {
				continue
			}
			_, _, prest, err = readTLV(prest) // errIndex
			if err != nil {
				continue
			}
			_, vblBody, _, err := readTLV(prest) // varbind list
			if err != nil {
				continue
			}
			var vbs []byte
			for len(vblBody) > 0 {
				var vbBody []byte
				_, vbBody, vblBody, err = readTLV(vblBody)
				if err != nil {
					break
				}
				_, oidB, _, err := readTLV(vbBody)
				if err != nil {
					continue
				}
				oidStr, err := decodeOID(oidB)
				if err != nil {
					continue
				}
				var val []byte
				switch oidStr {
				case oidIfOperStatus + ".1", oidIfOperStatus + ".3":
					val = encodeInt(1)
				case oidIfOperStatus + ".2":
					val = encodeInt(2)
				case oidIfHCInOctets + ".1", oidIfHCInOctets + ".2", oidIfHCInOctets + ".3":
					val = encodeTLV(tagCounter64, []byte{0x04, 0x00}) // Counter64 = 1024
				case oidIfHCOutOctets + ".1", oidIfHCOutOctets + ".2", oidIfHCOutOctets + ".3":
					val = encodeTLV(tagCounter64, []byte{0x08, 0x00}) // Counter64 = 2048
				default:
					val = encodeTLV(tagNoSuchInst, nil)
				}
				oEnc, _ := encodeOID(oidStr)
				vbs = append(vbs, encodeTLV(tagSequence, append(oEnc, val...))...)
			}
			respPDU := append(encodeInt(reqID), encodeInt(0)...)
			respPDU = append(respPDU, encodeInt(0)...)
			respPDU = append(respPDU, encodeTLV(tagSequence, vbs)...)
			msg := append(encodeInt(1), encodeTLV(tagOctetString, commB)...)
			msg = append(msg, encodeTLV(tagGetResponse, respPDU)...)
			_, _ = pc.WriteTo(encodeTLV(tagSequence, msg), addr)
		}
	}()

	ports, err := PollPorts(context.Background(), pc.LocalAddr().String(), "public", []PortRule{{Index: 1, Enabled: true}, {Index: 2, Enabled: true}, {Index: 3, Enabled: true}}, 2*time.Second)
	if err != nil {
		t.Fatalf("PollPorts failed: %v", err)
	}
	if got := reqCount.Load(); got != 1 {
		t.Fatalf("expected 1 batched SNMP request for 3 ports, got %d", got)
	}
	if len(ports) != 3 {
		t.Fatalf("expected 3 ports, got %d", len(ports))
	}
	if ports[0].OperStatus != 1 || ports[1].OperStatus != 2 || ports[2].OperStatus != 1 {
		t.Fatalf("unexpected oper status: %+v", ports)
	}
	if ports[0].InOctets != 1024 || ports[0].OutOctets != 2048 || !ports[0].Counter64 {
		t.Fatalf("unexpected counters: %+v", ports[0])
	}
}

// getFakeConn answers multi-OID GETs from a fixed OID->value map, optionally
// preceded by one stale response with a wrong request-id.
type getFakeConn struct {
	target   net.Addr
	values   map[string][]byte // oid -> encoded value TLV; absent = noSuchInstance
	requests int
	last     []byte
	stale    bool
}

func (f *getFakeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.requests++
	f.last = append([]byte{}, p...)
	return len(p), nil
}
func (f *getFakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	_, msg, _, err := readTLV(f.last)
	if err != nil {
		return 0, nil, err
	}
	_, _, rest, _ := readTLV(msg) // version
	_, comm, rest, _ := readTLV(rest)
	pduTag, pdu, _, _ := readTLV(rest)
	if pduTag != tagGetRequest {
		return 0, nil, errors.New("not a GET")
	}
	_, reqIDB, rest, _ := readTLV(pdu)
	reqID := decodeInt(reqIDB)
	if f.stale {
		f.stale = false
		reqID++ // late reply to an earlier request: must be discarded
	}
	_, _, rest, _ = readTLV(rest) // error-status
	_, _, rest, _ = readTLV(rest) // error-index
	_, vbList, _, _ := readTLV(rest)
	var vbs []byte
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
		val, ok := f.values[oidStr]
		if !ok {
			val = encodeTLV(tagNoSuchInst, nil)
		}
		oEnc, _ := encodeOID(oidStr)
		vbs = append(vbs, encodeTLV(tagSequence, append(oEnc, val...))...)
	}
	respPDU := append(encodeInt(reqID), encodeInt(0)...)
	respPDU = append(respPDU, encodeInt(0)...)
	respPDU = append(respPDU, encodeTLV(tagSequence, vbs)...)
	out := append(encodeInt(1), encodeTLV(tagOctetString, comm)...)
	out = append(out, encodeTLV(tagGetResponse, respPDU)...)
	return copy(b, encodeTLV(tagSequence, out)), f.target, nil
}
func (f *getFakeConn) Close() error                     { return nil }
func (f *getFakeConn) LocalAddr() net.Addr              { return f.target }
func (f *getFakeConn) SetDeadline(time.Time) error      { return nil }
func (f *getFakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *getFakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestPollWithConnBatchedStaleAndFallback32(t *testing.T) {
	target := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 161}
	fc := &getFakeConn{target: target, stale: true, values: map[string][]byte{
		oidIfOperStatus + ".1":  encodeInt(1),
		oidIfHCInOctets + ".1":  encodeTLV(tagCounter64, []byte{0x04, 0x00}), // 1024
		oidIfHCOutOctets + ".1": encodeTLV(tagCounter64, []byte{0x08, 0x00}), // 2048
		oidIfOperStatus + ".2":  encodeInt(2),
		// Port 2 has no 64-bit counters: absent HC OIDs must fall back to 32-bit.
		oidIfInOctets + ".2":  encodeTLV(tagCounter32, []byte{0x10, 0x00}), // 4096
		oidIfOutOctets + ".2": encodeTLV(tagCounter32, []byte{0x20, 0x00}), // 8192
	}}
	ports, err := pollWithConn(context.Background(), fc, target, "public",
		[]PortRule{{Index: 1, Enabled: true}, {Index: 2, Enabled: true}}, time.Second)
	if err != nil {
		t.Fatalf("pollWithConn: %v", err)
	}
	if fc.requests != 2 { // one batched GET + one batched 32-bit fallback GET
		t.Fatalf("expected 2 requests (batch + fallback), got %d", fc.requests)
	}
	if len(ports) != 2 || ports[0].InOctets != 1024 || ports[0].OutOctets != 2048 || !ports[0].Counter64 {
		t.Fatalf("port 1 mismatch: %+v", ports)
	}
	if ports[1].OperStatus != 2 || ports[1].InOctets != 4096 || ports[1].OutOctets != 8192 || ports[1].NoIn || ports[1].NoOut {
		t.Fatalf("port 2 fallback mismatch: %+v", ports[1])
	}
}

// No bandwidth number must be distinguishable from a real zero: the first
// sample has no rate yet, a missing counter is flagged, and only a computed
// rate sets has_in/has_out. The page turns these into a plain reason.
func TestIngestRatePresenceFlags(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	d := DeviceConfig{ID: "sw", Name: "core", Addr: "10.0.0.1", Enabled: true, IntervalSec: 60, Confirm: 1,
		Ports: []PortRule{{Index: 1, Name: "GE1", Enabled: true}, {Index: 2, Name: "GE2", Enabled: true}}}
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)
	m.ingestLocked(d, dr, []PortInfo{
		{Index: 1, Name: "GE1", OperStatus: 1, InOctets: 0, OutOctets: 0, Counter64: true},
		{Index: 2, Name: "GE2", OperStatus: 1, NoIn: true, NoOut: true},
	}, t0)
	st := dr.ports[1].status
	if st.HasIn || st.HasOut {
		t.Fatalf("first sample must not claim a rate: %+v", st)
	}
	st2 := dr.ports[2].status
	if !st2.NoIn || !st2.NoOut || st2.HasIn || st2.HasOut {
		t.Fatalf("missing counters must be flagged: %+v", st2)
	}
	// 60s later: in +75MB = 10 Mbps, out unchanged = a real 0 Mbps.
	m.ingestLocked(d, dr, []PortInfo{
		{Index: 1, Name: "GE1", OperStatus: 1, InOctets: 75_000_000, OutOctets: 0, Counter64: true},
		{Index: 2, Name: "GE2", OperStatus: 1, NoIn: true, NoOut: true},
	}, t0.Add(60*time.Second))
	st = dr.ports[1].status
	if !st.HasIn || st.InMbps != 10 || !st.HasOut || st.OutMbps != 0 {
		t.Fatalf("computed rates (incl. real zero) must set flags: %+v", st)
	}
}
