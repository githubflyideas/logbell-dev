// Package portmon provides zero-dependency SNMPv2c/v3 interface discovery and
// traffic spike/drop alerting for switches. It only polls devices the admin
// configured; alerts go through the normal Logbell alert path (recorded,
// ack/mute-aware), never a side channel.
package portmon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Standard IF-MIB OIDs.
const (
	oidSysUpTime     = "1.3.6.1.2.1.1.3.0"
	oidIfDescr       = "1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed       = "1.3.6.1.2.1.2.2.1.5"
	oidIfOperStatus  = "1.3.6.1.2.1.2.2.1.8"
	oidIfInOctets    = "1.3.6.1.2.1.2.2.1.10"
	oidIfOutOctets   = "1.3.6.1.2.1.2.2.1.16"
	oidIfName        = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHCInOctets  = "1.3.6.1.2.1.31.1.1.1.6"
	oidIfHCOutOctets = "1.3.6.1.2.1.31.1.1.1.10"
	oidIfHighSpeed   = "1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias       = "1.3.6.1.2.1.31.1.1.1.18"
)

// PortInfo describes a switch interface returned by SNMP IF-MIB discovery or polling.
type PortInfo struct {
	Index        int    `json:"index"`
	Name         string `json:"name"`
	Descr        string `json:"descr,omitempty"`
	Alias        string `json:"alias,omitempty"`
	SpeedMbps    int64  `json:"speed_mbps"`
	OperStatus   int    `json:"oper_status"` // 1=up, 2=down
	InOctets     uint64 `json:"in_octets"`
	OutOctets    uint64 `json:"out_octets"`
	Counter64    bool   `json:"counter64"`
	InCounter64  bool   `json:"-"`
	OutCounter64 bool   `json:"-"`
	NoIn         bool   `json:"-"`
	NoOut        bool   `json:"-"`
}

// ASN.1 / BER tag constants.
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagNull        = 0x05
	tagOID         = 0x06
	tagSequence    = 0x30
	tagCounter32   = 0x41
	tagGauge32     = 0x42
	tagTimeTicks   = 0x43
	tagCounter64   = 0x46
	tagNoSuchObj   = 0x80
	tagNoSuchInst  = 0x81
	tagEndOfMib    = 0x82
	tagGetRequest  = 0xa0
	tagGetNext     = 0xa1
	tagGetResponse = 0xa2
	tagGetBulk     = 0xa5
)

type varBind struct {
	oid   string
	tag   byte
	sVal  string
	uVal  uint64
	iVal  int64
	noVal bool
}

const (
	maxCommunityLen = 255
	maxPorts        = 4096
	maxStringLen    = 256
	maxWalkVars     = 8192
)

// DefaultSNMPPort is the UDP port switches listen on unless changed.
const DefaultSNMPPort = 161

// splitAddr checks a switch address (host or host:port, the shape older
// configs stored) and returns host and port separately. Control
// characters, whitespace and URL-like input are rejected with a hint
// instead of being guessed at.
func splitAddr(addr string) (string, int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, errors.New("the switch address is empty: enter an IP address, for example 10.0.0.1")
	}
	if len(addr) > 255 || strings.ContainsAny(addr, " \t\r\n/\\@?#") {
		return "", 0, fmt.Errorf("invalid switch address: %q (enter an IP address, for example 10.0.0.1)", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "161"
		if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
			host = addr[1 : len(addr)-1]
		}
	}
	if host == "" {
		return "", 0, fmt.Errorf("invalid switch address: %q", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("invalid SNMP port: %q (1-65535)", port)
	}
	return host, n, nil
}

// Endpoint joins a switch host and UDP port into a dialable address.
// Port 0 means the default 161; an explicit port wins over one embedded
// in addr by an older config.
func Endpoint(addr string, port int) (string, error) {
	host, embedded, err := splitAddr(addr)
	if err != nil {
		return "", err
	}
	if port == 0 {
		port = embedded
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid SNMP port: %d (1-65535)", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func validateAddr(addr string) (string, error) { return Endpoint(addr, 0) }

func validateCommunity(c string) error {
	if len(c) > maxCommunityLen {
		return fmt.Errorf("the community is too long (at most %d bytes)", maxCommunityLen)
	}
	for _, r := range c {
		if r < 0x20 || r == 0x7f {
			return errors.New("the community must not contain control characters")
		}
	}
	return nil
}

// cleanString caps device-supplied strings and strips control characters so a
// hostile or broken agent cannot inject terminal escapes or bloat storage.
func cleanString(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxStringLen {
		s = s[:maxStringLen]
	}
	return s
}

func parseOID(s string) ([]int, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), ".")
	if s == "" {
		return nil, errors.New("empty OID")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 32 {
		return nil, fmt.Errorf("OID too long: %q", s)
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid OID %q", s)
		}
		out[i] = n
	}
	return out, nil
}

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf [8]byte
	i := len(buf)
	for x := n; x > 0; x >>= 8 {
		i--
		buf[i] = byte(x & 0xff)
	}
	out := make([]byte, 1+len(buf)-i)
	out[0] = byte(0x80 | (len(buf) - i))
	copy(out[1:], buf[i:])
	return out
}

func encodeTLV(tag byte, payload []byte) []byte {
	l := encodeLength(len(payload))
	out := make([]byte, 0, 1+len(l)+len(payload))
	out = append(out, tag)
	out = append(out, l...)
	out = append(out, payload...)
	return out
}

func encodeInt(v int64) []byte {
	var buf [9]byte
	i := len(buf)
	for {
		i--
		buf[i] = byte(v & 0xff)
		v >>= 8
		if (v == 0 && buf[i]&0x80 == 0) || (v == -1 && buf[i]&0x80 != 0) {
			break
		}
	}
	return encodeTLV(tagInteger, buf[i:])
}

func encodeBase128(n int) []byte {
	if n == 0 {
		return []byte{0}
	}
	var buf [10]byte
	i := len(buf)
	for x := n; x > 0; x >>= 7 {
		i--
		buf[i] = byte(x & 0x7f)
		if i < len(buf)-1 {
			buf[i] |= 0x80
		}
	}
	return buf[i:]
}

func encodeOID(oid string) ([]byte, error) {
	arcs, err := parseOID(oid)
	if err != nil {
		return nil, err
	}
	if len(arcs) < 2 {
		return nil, fmt.Errorf("OID too short: %q", oid)
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, fmt.Errorf("invalid OID first arcs: %q", oid)
	}
	payload := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, a := range arcs[2:] {
		payload = append(payload, encodeBase128(a)...)
	}
	return encodeTLV(tagOID, payload), nil
}

func buildSNMPRequest(pduTag byte, reqID int32, community string, maxRep int, oid string) ([]byte, error) {
	field2 := 0
	if pduTag == tagGetBulk {
		field2 = maxRep
	}
	pdu, err := buildPDU(pduTag, reqID, field2, []string{oid})
	if err != nil {
		return nil, err
	}
	var msg []byte
	msg = append(msg, encodeInt(1)...) // SNMPv2c
	msg = append(msg, encodeTLV(tagOctetString, []byte(community))...)
	msg = append(msg, pdu...)
	return encodeTLV(tagSequence, msg), nil
}

func readTLV(b []byte) (tag byte, val []byte, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("truncated BER TLV")
	}
	tag = b[0]
	lb := b[1]
	idx := 2
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		n := int(lb & 0x7f)
		if n == 0 || n > 3 || len(b) < idx+n { // indefinite form and >16MiB lengths are never valid here
			return 0, nil, nil, errors.New("invalid BER length")
		}
		for i := 0; i < n; i++ {
			length = (length << 8) | int(b[idx+i])
		}
		idx += n
	}
	if len(b) < idx+length {
		return 0, nil, nil, errors.New("truncated BER value")
	}
	return tag, b[idx : idx+length], b[idx+length:], nil
}

func decodeInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int64(x)
	}
	return v
}

func decodeUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func decodeOID(b []byte) (string, error) {
	if len(b) == 0 || len(b) > 128 {
		return "", errors.New("invalid OID bytes")
	}
	first := int(b[0])
	arc0 := first / 40
	if arc0 > 2 {
		arc0 = 2
	}
	arcs := []string{strconv.Itoa(arc0), strconv.Itoa(first - arc0*40)}
	var cur uint64
	pending := false
	for i := 1; i < len(b); i++ {
		if cur > (1 << 57) {
			return "", errors.New("OID arc overflow")
		}
		cur = (cur << 7) | uint64(b[i]&0x7f)
		pending = b[i]&0x80 != 0
		if !pending {
			arcs = append(arcs, strconv.FormatUint(cur, 10))
			cur = 0
			if len(arcs) > 32 {
				return "", errors.New("OID too long")
			}
		}
	}
	if pending {
		return "", errors.New("truncated OID arc")
	}
	return strings.Join(arcs, "."), nil
}

func compareOIDStr(a, b string) int {
	pa, ea := parseOID(a)
	pb, eb := parseOID(b)
	if ea != nil || eb != nil {
		return strings.Compare(a, b)
	}
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

func parseSNMPResponse(pkt []byte, wantReqID int32, wantCommunity string) (errStatus int64, vbs []varBind, err error) {
	tag, msg, _, err := readTLV(pkt)
	if err != nil || tag != tagSequence {
		return 0, nil, errors.New("invalid SNMP packet")
	}
	vt, verVal, rest, err := readTLV(msg) // version
	if err != nil || vt != tagInteger || len(verVal) > 4 || decodeInt(verVal) != 1 {
		return 0, nil, errors.New("not an SNMPv2c packet")
	}
	ct, commVal, rest, err := readTLV(rest) // community
	if err != nil || ct != tagOctetString || string(commVal) != wantCommunity {
		return 0, nil, errors.New("SNMP community mismatch")
	}
	pduTag, pdu, _, err := readTLV(rest)
	if err != nil || pduTag != tagGetResponse {
		return 0, nil, fmt.Errorf("unexpected SNMP PDU tag 0x%x", pduTag)
	}
	return parsePDU(pduTag, pdu, wantReqID)
}

// buildSNMPMultiGetRequest builds one SNMPv2c GET PDU carrying many OIDs.
func buildSNMPMultiGetRequest(reqID int32, community string, oids []string) ([]byte, error) {
	pdu, err := buildPDU(tagGetRequest, reqID, 0, oids)
	if err != nil {
		return nil, err
	}
	var msg []byte
	msg = append(msg, encodeInt(1)...) // SNMPv2c
	msg = append(msg, encodeTLV(tagOctetString, []byte(community))...)
	msg = append(msg, pdu...)
	return encodeTLV(tagSequence, msg), nil
}

// batchFetcher carries the state of one snmpGetBatch call: the learned
// chunk-size cap and whether anything has answered yet. Large chassis
// agents commonly cap the PDU size (tooBig) or silently drop oversized
// requests, and UDP datagrams get lost; none of that may zero out the
// whole device, so chunks shrink, retry, and partial results are kept.
type batchFetcher struct {
	ctx       context.Context
	client    *snmpClient
	timeout   time.Duration
	reqID     int32
	cap       int  // current chunk size; grows back after a timeout split
	capCeil   int  // learned ceiling from tooBig / repeated timeout splits
	timeoutAt int  // largest chunk size that timed out and split
	succeeded bool // at least one chunk answered
	dead      bool // agent unreachable: stop probing
	leafFails int  // consecutive single-OID failures after some success
	lastErr   error
}

// fetch queries one chunk, splitting it when the agent rejects or drops
// it. It returns whatever answered; an error only when nothing in the
// chunk answered.
func (f *batchFetcher) fetch(oids []string) ([]varBind, error) {
	if f.dead {
		return nil, f.lastErr
	}
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	// Small chunks get one retry (plain packet loss); large chunks split
	// immediately on timeout because the agent may be dropping the PDU
	// for its size, and retrying it unchanged just burns another timeout.
	attempts := 1
	if f.succeeded && len(oids) <= 15 {
		attempts = 2
	}
	var es int64
	var vbs []varBind
	var err error
	for i := 0; i < attempts; i++ {
		f.reqID++
		es, vbs, err = f.client.exchange(f.ctx, tagGetRequest, f.reqID, 0, oids, f.timeout)
		if err == nil {
			break
		}
		if f.ctx.Err() != nil {
			return nil, f.ctx.Err()
		}
	}
	if err == nil && es == 0 {
		f.succeeded = true
		f.leafFails = 0
		return vbs, nil
	}
	if err == nil {
		err = fmt.Errorf("SNMP GET returned error status %d", es)
	}
	f.lastErr = err
	if len(oids) == 1 {
		f.leafFails++
		if !f.succeeded || f.leafFails >= 8 {
			// Nothing has ever answered, or the agent died mid-poll:
			// stop instead of timing out on every remaining OID.
			f.dead = true
		}
		return nil, err
	}
	// Split and retry both halves. A tooBig proves the size ceiling; a
	// timeout split only lowers the current chunk size (it grows back
	// after successes, so one lost datagram does not shrink the whole
	// poll), unless chunks keep timing out at the same size, which is
	// how an agent silently dropping oversized PDUs behaves.
	half := len(oids) / 2
	if es != 0 {
		if len(oids)-1 < f.capCeil {
			f.capCeil = len(oids) - 1
		}
	} else if f.timeoutAt >= len(oids) && len(oids)-1 < f.capCeil {
		f.capCeil = len(oids) - 1
	} else if len(oids) > f.timeoutAt {
		f.timeoutAt = len(oids)
	}
	if half < f.cap {
		f.cap = half
	}
	left, lerr := f.fetch(oids[:half])
	right, rerr := f.fetch(oids[half:])
	out := append(left, right...)
	if len(out) > 0 {
		return out, nil
	}
	if lerr != nil {
		return nil, lerr
	}
	return nil, rerr
}

// snmpGetBatch queries many OIDs with SNMPv2c GETs of up to 45 OIDs
// (15 ports x 3 OIDs, well under a typical 1400-byte UDP MTU), shrinking
// the chunk when the agent caps the PDU size. Partial results are
// returned with a nil error; an error means nothing answered at all.
func snmpGetBatch(ctx context.Context, conn net.PacketConn, target net.Addr, community string, oids []string, timeout time.Duration) ([]varBind, error) {
	return snmpGetBatchClient(ctx, newSNMPClient(conn, target, Credentials{Community: community}), oids, timeout)
}

func snmpGetBatchClient(ctx context.Context, client *snmpClient, oids []string, timeout time.Duration) ([]varBind, error) {
	if len(oids) == 0 {
		return nil, nil
	}
	f := &batchFetcher{
		ctx: ctx, client: client, timeout: timeout,
		reqID: int32(time.Now().UnixNano() & 0x7fffffff), cap: 45, capCeil: 45,
	}
	var all []varBind
	for lo := 0; lo < len(oids); {
		if err := ctx.Err(); err != nil {
			if len(all) > 0 {
				return all, nil
			}
			return all, err
		}
		hi := lo + f.cap
		if hi > len(oids) {
			hi = len(oids)
		}
		vbs, err := f.fetch(oids[lo:hi])
		all = append(all, vbs...)
		if err != nil && f.dead {
			break
		}
		if err == nil && f.cap < f.capCeil {
			f.cap = min(f.capCeil, f.cap*2) // grow back after a timeout split
		}
		lo = hi
	}
	if len(all) == 0 && f.lastErr != nil {
		return nil, f.lastErr
	}
	return all, nil
}

// walk performs an SNMPv2c walk starting at rootOID using GETBULK. The
// repetition count adapts: a tooBig (or a timeout, which is how some
// agents drop oversized responses) halves it instead of degrading to
// one GETNEXT per row, which on a 300-interface chassis means thousands
// of requests and an overall timeout before the counter tables are even
// reached. Partial results are returned together with the error so the
// caller can fill the gaps with targeted GETs.
func walk(ctx context.Context, conn net.PacketConn, target net.Addr, community, rootOID string, timeout time.Duration) ([]varBind, error) {
	return walkClient(ctx, newSNMPClient(conn, target, Credentials{Community: community}), rootOID, timeout)
}

func walkClient(ctx context.Context, client *snmpClient, rootOID string, timeout time.Duration) ([]varBind, error) {
	prefix := strings.TrimPrefix(rootOID, ".") + "."
	curOID := rootOID
	var out []varBind
	useBulk := true
	reprobeBulk := false // GETNEXT proved the agent alive after bulk timeouts
	maxRep := 25
	maxRepCeil := 25 // learned ceiling: a tooBig at N caps growth at N-1
	retried := false // one plain retry per position before shrinking
	reqID := int32(time.Now().UnixNano() & 0x7fffffff)

	for iter := 0; iter < maxWalkVars+64; iter++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		reqID++
		pduTag := byte(tagGetNext)
		if useBulk {
			pduTag = tagGetBulk
		}
		field2 := 0
		if pduTag == tagGetBulk {
			field2 = maxRep
		}
		es, vbs, err := client.exchange(ctx, pduTag, reqID, field2, []string{curOID}, timeout)
		if err != nil || es != 0 || len(vbs) == 0 {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			// Shrink before giving up: tooBig means the response did not
			// fit, a timeout may mean it was dropped for the same reason.
			if useBulk && maxRep > 1 && (es != 0 || len(out) > 0) {
				if err != nil && !retried {
					retried = true // one plain retry: maybe just packet loss
					continue
				}
				if maxRep-1 < maxRepCeil {
					maxRepCeil = maxRep - 1
				}
				maxRep /= 2
				retried = false
				continue
			}
			if useBulk && err != nil && len(out) == 0 && !retried {
				retried = true // nothing yet: one retry, then prove liveness with GETNEXT
				continue
			}
			if useBulk {
				useBulk = false // no GETBULK, or bulk replies are being dropped
				reprobeBulk = err != nil && len(out) == 0
				retried = false
				continue
			}
			if err != nil && !retried {
				retried = true
				continue
			}
			if err != nil {
				return out, err
			}
			if es != 0 {
				return out, fmt.Errorf("SNMP walk returned error status %d", es)
			}
			return out, nil // empty response: end of table
		}
		retried = false
		if useBulk && len(vbs) >= maxRep && maxRep < maxRepCeil {
			// Full page at a shrunken size: grow back toward the ceiling
			// so a size-capped agent still walks in large steps.
			maxRep = min(maxRepCeil, maxRep*3/2+1)
		}
		advanced := false
		for _, vb := range vbs {
			if vb.noVal || !strings.HasPrefix(vb.oid, prefix) {
				return out, nil
			}
			if compareOIDStr(vb.oid, curOID) <= 0 {
				return out, nil // non-advancing agent: stop instead of looping
			}
			if len(out) >= maxWalkVars {
				return out, nil
			}
			curOID = vb.oid
			out = append(out, vb)
			advanced = true
		}
		if !advanced {
			break
		}
		if reprobeBulk {
			// The agent is alive; bulk was timing out, so re-probe it at
			// a small repetition count instead of walking row by row.
			reprobeBulk = false
			useBulk = true
			maxRep = 5
			maxRepCeil = 12
		}
	}
	return out, nil
}

func suffixIndex(oid, root string) (int, bool) {
	prefix := strings.TrimPrefix(root, ".") + "."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(oid, prefix))
	return n, err == nil && n > 0
}

// DiscoverPorts fetches all interfaces and current counters from a switch via SNMPv2c.
func DiscoverPorts(ctx context.Context, addr, community string, timeout time.Duration) ([]PortInfo, error) {
	return DiscoverPortsAuth(ctx, addr, Credentials{Community: community}, timeout)
}

// DiscoverPortsAuth is DiscoverPorts with v2c or v3 USM credentials.
func DiscoverPortsAuth(ctx context.Context, addr string, cred Credentials, timeout time.Duration) ([]PortInfo, error) {
	var err error
	addr, err = validateAddr(addr)
	if err != nil {
		return nil, err
	}
	cred.normalize()
	if cred.Version == "v2c" && cred.Community == "" {
		cred.Community = "public"
	}
	if err := validateCredentials(cred); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr) // addr already validated above
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }() // read-only UDP socket, nothing to flush
	return discoverWithClient(ctx, newSNMPClient(conn, udpAddr, cred), addr, timeout)
}

func discoverWithConn(ctx context.Context, conn net.PacketConn, udpAddr net.Addr, addr, community string, timeout time.Duration) ([]PortInfo, error) {
	return discoverWithClient(ctx, newSNMPClient(conn, udpAddr, Credentials{Community: community}), addr, timeout)
}

func discoverWithClient(ctx context.Context, client *snmpClient, addr string, timeout time.Duration) ([]PortInfo, error) {

	ports := map[int]*PortInfo{}
	ensure := func(idx int) *PortInfo {
		p := ports[idx]
		if p == nil {
			p = &PortInfo{Index: idx}
			ports[idx] = p
		}
		return p
	}
	// walkTable walks one column and applies every row that arrived, even
	// when the walk ends in an error part-way: on a large chassis a
	// partial table plus targeted fills beats discarding the whole table.
	walkTable := func(root string, apply func(idx int, vb varBind)) int {
		vbs, _ := walkClient(ctx, client, root, timeout) // partial rows are kept; fillMissing fetches the rest
		n := 0
		for _, vb := range vbs {
			if idx, ok := suffixIndex(vb.oid, root); ok && !vb.noVal {
				apply(idx, vb)
				n++
			}
		}
		return n
	}
	// fillMissing fetches one column for the given indexes with batched
	// GETs (the same adaptive path polling uses).
	fillMissing := func(root string, idxs []int, apply func(idx int, vb varBind)) {
		if len(idxs) == 0 {
			return
		}
		oids := make([]string, 0, len(idxs))
		for _, idx := range idxs {
			oids = append(oids, fmt.Sprintf("%s.%d", root, idx))
		}
		vbs, _ := snmpGetBatchClient(ctx, client, oids, timeout) // best effort: ports still missing stay unknown
		for _, vb := range vbs {
			if idx, ok := suffixIndex(vb.oid, root); ok && !vb.noVal {
				apply(idx, vb)
			}
		}
	}
	missing := func(seen map[int]bool) []int {
		var out []int
		for idx := range ports {
			if !seen[idx] {
				out = append(out, idx)
			}
		}
		sort.Ints(out)
		return out
	}

	// Fast liveness probe: a dead device or wrong community otherwise
	// burns bulk timeout + retry + GETNEXT timeout + retry (~12s) before
	// the first error, which reads as the program hanging. One GET with
	// one retry settles it in about two seconds.
	probeOID := oidIfDescr
	alive := false
	for attempt := 0; attempt < 3 && !alive; attempt++ {
		_, vbs, err := client.exchange(ctx, tagGetNext, int32(0x1000+attempt), 0, []string{probeOID}, time.Second)
		if err == nil && len(vbs) > 0 {
			alive = true
		}
		if err != nil && strings.Contains(err.Error(), "SNMPv3") {
			return nil, err // plain auth/user failure, retrying will not help
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if !alive {
		return nil, fmt.Errorf("cannot reach %s over SNMP: no reply (check the address, UDP port and the community or v3 credentials)", addr)
	}

	// ifDescr is the baseline table; fail early if unreachable. A partial
	// descr walk still proceeds: the other tables name the rest.
	descrVBs, err := walkClient(ctx, client, oidIfDescr, timeout)
	if len(descrVBs) == 0 {
		if err != nil {
			// A wrong community looks exactly like a dead device: the
			// agent silently drops the request. Say so instead of
			// leaving a bare i/o timeout to guess from.
			return nil, fmt.Errorf("cannot reach %s over SNMP: %w", addr, err)
		}
		return nil, fmt.Errorf("SNMP returned no ports (check address %s and the community or v3 credentials)", addr)
	}
	if len(descrVBs) > maxPorts {
		descrVBs = descrVBs[:maxPorts]
	}
	for _, vb := range descrVBs {
		if idx, ok := suffixIndex(vb.oid, oidIfDescr); ok {
			p := ensure(idx)
			p.Descr = vb.sVal
			if p.Name == "" {
				p.Name = vb.sVal
			}
		}
	}

	// Traffic data first, cosmetics last: on a 300-interface chassis the
	// walks take real time, and an overall deadline must cut the alias
	// table before it cuts the octet counters this feature exists for.
	seenOper := map[int]bool{}
	walkTable(oidIfOperStatus, func(idx int, vb varBind) {
		if vb.iVal >= 1 && vb.iVal <= 7 {
			ensure(idx).OperStatus = int(vb.iVal)
			seenOper[idx] = true
		}
	})
	// Prefer 64-bit HC octet counters per direction, falling back
	// independently to 32-bit counters for whatever is still missing.
	seenIn := map[int]bool{}
	seenOut := map[int]bool{}
	applyHCIn := func(idx int, vb varBind) {
		p := ensure(idx)
		p.InOctets = vb.uVal
		p.Counter64 = true
		p.InCounter64 = true
		seenIn[idx] = true
	}
	applyHCOut := func(idx int, vb varBind) {
		p := ensure(idx)
		p.OutOctets = vb.uVal
		p.Counter64 = true
		p.OutCounter64 = true
		seenOut[idx] = true
	}
	hcInRows := walkTable(oidIfHCInOctets, applyHCIn)
	hcOutRows := walkTable(oidIfHCOutOctets, applyHCOut)
	seenSpeed := map[int]bool{}
	speedRows := walkTable(oidIfHighSpeed, func(idx int, vb varBind) {
		ensure(idx).SpeedMbps = int64(vb.uVal)
		seenSpeed[idx] = true
	})
	if speedRows == 0 {
		walkTable(oidIfSpeed, func(idx int, vb varBind) {
			ensure(idx).SpeedMbps = int64(vb.uVal / 1_000_000)
			seenSpeed[idx] = true
		})
	}
	walkTable(oidIfName, func(idx int, vb varBind) {
		if vb.sVal != "" {
			ensure(idx).Name = vb.sVal
		}
	})
	walkTable(oidIfAlias, func(idx int, vb varBind) {
		ensure(idx).Alias = vb.sVal
	})

	// Fill whatever the walks missed (partial timeout, size-capped agent)
	// with targeted batched GETs for exactly the known indexes.
	fillMissing(oidIfOperStatus, missing(seenOper), func(idx int, vb varBind) {
		if vb.iVal >= 1 && vb.iVal <= 7 {
			ensure(idx).OperStatus = int(vb.iVal)
			seenOper[idx] = true
		}
	})
	if hcInRows > 0 {
		fillMissing(oidIfHCInOctets, missing(seenIn), applyHCIn)
	}
	fillMissing(oidIfInOctets, missing(seenIn), func(idx int, vb varBind) {
		ensure(idx).InOctets = vb.uVal
		seenIn[idx] = true
	})
	if hcOutRows > 0 {
		fillMissing(oidIfHCOutOctets, missing(seenOut), applyHCOut)
	}
	fillMissing(oidIfOutOctets, missing(seenOut), func(idx int, vb varBind) {
		ensure(idx).OutOctets = vb.uVal
		seenOut[idx] = true
	})
	if speedRows > 0 {
		fillMissing(oidIfHighSpeed, missing(seenSpeed), func(idx int, vb varBind) {
			ensure(idx).SpeedMbps = int64(vb.uVal)
			seenSpeed[idx] = true
		})
	}
	fillMissing(oidIfSpeed, missing(seenSpeed), func(idx int, vb varBind) {
		ensure(idx).SpeedMbps = int64(vb.uVal / 1_000_000)
		seenSpeed[idx] = true
	})

	for idx, p := range ports {
		if !seenIn[idx] {
			p.NoIn = true
		}
		if !seenOut[idx] {
			p.NoOut = true
		}
	}

	out := make([]PortInfo, 0, len(ports))
	for _, p := range ports {
		if p.Name == "" {
			p.Name = fmt.Sprintf("if%d", p.Index)
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

// PollPorts fetches the selected ports of one device with batched SNMP
// GETs (one PDU per 45 OIDs): ifOperStatus plus the 64-bit octet counters
// for every target, falling back to one batched 32-bit GET for counters the
// device does not expose as 64-bit. No full-table walk, no per-port queries.
func PollPorts(ctx context.Context, addr, community string, targets []PortRule, timeout time.Duration) ([]PortInfo, error) {
	return PollPortsAuth(ctx, addr, Credentials{Community: community}, targets, timeout)
}

// PollPortsAuth is PollPorts with v2c or v3 USM credentials.
func PollPortsAuth(ctx context.Context, addr string, cred Credentials, targets []PortRule, timeout time.Duration) ([]PortInfo, error) {
	var ports []PortInfo
	err := withDevice(addr, cred, targets, timeout, func(client *snmpClient, timeout time.Duration) (err error) {
		ports, err = pollWithClient(ctx, client, targets, timeout)
		return err
	})
	return ports, err
}

// request is what the monitor wants to know from a device.
type request struct {
	ports, all []PortRule     // to be read now, and all that are monitored
	lastUp     uint64         // the uptime at the last poll, 0 when it is not known
	failing    bool           // the device did not answer the last time
	check      bool           // check the interface numbers in any case
	gone       map[int]string // ports it did not have at the last check
}

// pollResult is one poll of a device by the monitor.
type pollResult struct {
	ports     []PortInfo
	uptime    uint64
	restarted bool           // the device started anew since the last poll
	named     bool           // the interface numbers were checked
	index     map[string]int // they changed: the current ones by name; the readings are not valid
}

// pollDevice polls the ports. After a restart of the device, or when asked, it also checks whether the numbers still belong to them.
func pollDevice(ctx context.Context, addr string, cred Credentials, q request, timeout time.Duration) (res pollResult, err error) {
	err = withDevice(addr, cred, q.ports, timeout, func(client *snmpClient, timeout time.Duration) (err error) {
		// The uptime is asked for first: a device that is gone is noticed after two small requests, where
		// the ports would be asked for in smaller and smaller portions, in case it was only their number.
		res.uptime, err = uptime(ctx, client, timeout)
		if silent(err) && (q.lastUp > 0 || q.failing) {
			if res.uptime, err = uptime(ctx, client, timeout); silent(err) {
				return err
			}
		}
		if res.ports, err = pollWithClient(ctx, client, q.ports, timeout); err != nil {
			return err
		}
		res.restarted = res.uptime < q.lastUp && res.uptime > 0
		if res.named = q.check || res.restarted; res.named {
			res.index = moved(ctx, client, q.all, q.gone, timeout)
		}
		return nil
	})
	return res, err
}

var errNoAnswer = errors.New("no SNMP answer (timeout); check that the device is on, its address, the community and firewalls")

// silent reports whether an error means that nothing came back.
func silent(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// withDevice checks the parameters and opens a socket for f.
func withDevice(addr string, cred Credentials, targets []PortRule, timeout time.Duration, f func(*snmpClient, time.Duration) error) error {
	if len(targets) == 0 {
		return nil
	}
	if len(targets) > maxPorts {
		return fmt.Errorf("too many ports (at most %d)", maxPorts)
	}
	var err error
	addr, err = validateAddr(addr)
	if err != nil {
		return err
	}
	cred.normalize()
	if cred.Version == "v2c" && cred.Community == "" {
		cred.Community = "public"
	}
	if err := validateCredentials(cred); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr) // addr already validated above
	if err != nil {
		return err
	}
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }() // read-only UDP socket, nothing to flush
	return f(newSNMPClient(conn, udpAddr, cred), timeout)
}

func pollWithConn(ctx context.Context, conn net.PacketConn, udpAddr net.Addr, community string, targets []PortRule, timeout time.Duration) ([]PortInfo, error) {
	return pollWithClient(ctx, newSNMPClient(conn, udpAddr, Credentials{Community: community}), targets, timeout)
}

func pollWithClient(ctx context.Context, client *snmpClient, targets []PortRule, timeout time.Duration) ([]PortInfo, error) {
	byIdx := make(map[int]*PortInfo, len(targets))
	oids := make([]string, 0, len(targets)*3)
	for _, t := range targets {
		if t.Index <= 0 {
			continue
		}
		if _, dup := byIdx[t.Index]; dup {
			continue
		}
		byIdx[t.Index] = &PortInfo{
			Index:     t.Index,
			Name:      t.Name,
			Alias:     t.Alias,
			SpeedMbps: t.SpeedMbps,
		}
		oids = append(oids,
			fmt.Sprintf("%s.%d", oidIfOperStatus, t.Index),
			fmt.Sprintf("%s.%d", oidIfHCInOctets, t.Index),
			fmt.Sprintf("%s.%d", oidIfHCOutOctets, t.Index),
		)
	}

	vbs, err := snmpGetBatchClient(ctx, client, oids, timeout)
	if err != nil {
		return nil, err
	}

	seenIn := map[int]bool{}
	seenOut := map[int]bool{}
	var fb32 []string
	for _, vb := range vbs {
		if idx, ok := suffixIndex(vb.oid, oidIfOperStatus); ok {
			if p := byIdx[idx]; p != nil && !vb.noVal && vb.iVal >= 1 && vb.iVal <= 7 {
				p.OperStatus = int(vb.iVal)
			}
			continue
		}
		if idx, ok := suffixIndex(vb.oid, oidIfHCInOctets); ok {
			if p := byIdx[idx]; p != nil {
				if !vb.noVal {
					p.InOctets = vb.uVal
					p.Counter64 = true
					p.InCounter64 = true
					seenIn[idx] = true
				} else {
					fb32 = append(fb32, fmt.Sprintf("%s.%d", oidIfInOctets, idx))
				}
			}
			continue
		}
		if idx, ok := suffixIndex(vb.oid, oidIfHCOutOctets); ok {
			if p := byIdx[idx]; p != nil {
				if !vb.noVal {
					p.OutOctets = vb.uVal
					p.Counter64 = true
					p.OutCounter64 = true
					seenOut[idx] = true
				} else {
					fb32 = append(fb32, fmt.Sprintf("%s.%d", oidIfOutOctets, idx))
				}
			}
		}
	}
	if len(fb32) > 0 {
		if vbs32, err := snmpGetBatchClient(ctx, client, fb32, timeout); err == nil {
			for _, vb := range vbs32 {
				if idx, ok := suffixIndex(vb.oid, oidIfInOctets); ok {
					if p := byIdx[idx]; p != nil && !vb.noVal {
						p.InOctets = vb.uVal
						seenIn[idx] = true
					}
				} else if idx, ok := suffixIndex(vb.oid, oidIfOutOctets); ok {
					if p := byIdx[idx]; p != nil && !vb.noVal {
						p.OutOctets = vb.uVal
						seenOut[idx] = true
					}
				}
			}
		}
	}
	out := make([]PortInfo, 0, len(byIdx))
	for idx, p := range byIdx {
		if !seenIn[idx] {
			p.NoIn = true
		}
		if !seenOut[idx] {
			p.NoOut = true
		}
		if p.Name == "" {
			p.Name = fmt.Sprintf("if%d", p.Index)
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}
