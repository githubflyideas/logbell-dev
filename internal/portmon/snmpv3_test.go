package portmon

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// v3Agent simulates an SNMPv3 USM agent over a fake PacketConn: engine
// discovery Report, auth verification, priv decryption, then IF-MIB data
// from the shared bigAgent tables.
type v3Agent struct {
	*bigAgent
	cred     Credentials
	engineID []byte
	boots    int32
	engTime  int32
	last     []byte
}

func newV3Agent(ports int, cred Credentials) *v3Agent {
	cred.normalize()
	return &v3Agent{bigAgent: newBigAgent(ports), cred: cred,
		engineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x01, 0x02, 0x03}, boots: 7, engTime: 4242}
}

func (a *v3Agent) WriteTo(p []byte, _ net.Addr) (int, error) {
	a.requests++
	a.last = append([]byte{}, p...)
	return len(p), nil
}

func (a *v3Agent) serverClient() *snmpClient {
	c := newSNMPClient(a.bigAgent, a.target, a.cred)
	c.engineID, c.boots, c.engineTime = a.engineID, a.boots, a.engTime
	c.deriveKeys()
	return c
}

func (a *v3Agent) report(msgID int32, oid string) []byte {
	eo, _ := encodeOID(oid)
	vb := encodeTLV(tagSequence, append(eo, encodeTLV(tagCounter32, []byte{1})...))
	var body []byte
	body = append(body, encodeInt(0)...)
	body = append(body, encodeInt(0)...)
	body = append(body, encodeInt(0)...)
	body = append(body, encodeTLV(tagSequence, vb)...)
	pdu := encodeTLV(tagReport, body)
	// Reports for discovery/auth failures go out noAuthNoPriv.
	c := a.serverClient()
	c.msgID = msgID - 1
	pkt, _, err := c.buildV3(pdu, a.cred.User, false, false)
	if err != nil {
		panic(err)
	}
	return pkt
}

func (a *v3Agent) ReadFrom(b []byte) (int, net.Addr, error) {
	pkt := a.last
	_, msg, _, err := readTLV(pkt)
	if err != nil {
		return 0, nil, err
	}
	_, _, rest, _ := readTLV(msg) // version
	_, hdr, rest, _ := readTLV(rest)
	_, msgIDVal, hdrRest, _ := readTLV(hdr)
	msgID := int32(decodeInt(msgIDVal))
	_, _, hdrRest, _ = readTLV(hdrRest)
	_, flagsVal, _, _ := readTLV(hdrRest)
	flags := flagsVal[0]
	_, secOuter, rest, _ := readTLV(rest)
	_, sec, _, _ := readTLV(secOuter)
	_, _, sec, _ = readTLV(sec) // engineID
	_, _, sec, _ = readTLV(sec) // boots
	_, _, sec, _ = readTLV(sec) // time
	_, userVal, sec, _ := readTLV(sec)
	_, authVal, sec, _ := readTLV(sec)
	_, privVal, _, _ := readTLV(sec)

	if len(userVal) == 0 { // engine discovery
		return copy(b, a.report(msgID, oidUSM+"4.0")), a.target, nil
	}
	if string(userVal) != a.cred.User {
		return copy(b, a.report(msgID, oidUSM+"3.0")), a.target, nil
	}
	srv := a.serverClient()
	if a.cred.auth() {
		_, truncLen, _ := authHash(a.cred.AuthProto)
		idx := bytes.LastIndex(pkt, authVal)
		zeroed := append([]byte{}, pkt...)
		for i := 0; i < truncLen && idx >= 0; i++ {
			zeroed[idx+i] = 0
		}
		hf, _, _ := authHash(a.cred.AuthProto)
		mac := hmac.New(hf, srv.authKey)
		mac.Write(zeroed)
		if idx < 0 || !hmac.Equal(mac.Sum(nil)[:truncLen], authVal) {
			return copy(b, a.report(msgID, oidUSM+"5.0")), a.target, nil
		}
	}
	scoped := rest
	if flags&0x02 != 0 {
		_, enc, _, err := readTLV(rest)
		if err != nil {
			return 0, nil, err
		}
		plain, err := srv.decrypt(enc, privVal, a.boots, a.engTime)
		if err != nil {
			return copy(b, a.report(msgID, oidUSM+"6.0")), a.target, nil
		}
		scoped = plain
	}
	_, scopedBody, _, err := readTLV(scoped)
	if err != nil {
		return 0, nil, err
	}
	_, _, scopedBody, _ = readTLV(scopedBody)
	_, _, scopedBody, _ = readTLV(scopedBody)
	pduTag, pdu, _, err := readTLV(scopedBody)
	if err != nil {
		return 0, nil, err
	}
	_, reqIDVal, pduRest, _ := readTLV(pdu)
	_, _, pduRest, _ = readTLV(pduRest)
	_, f3, pduRest, _ := readTLV(pduRest)
	_, vbList, _, _ := readTLV(pduRest)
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
	var respVBs []byte
	switch pduTag {
	case tagGetRequest:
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
	var rBody []byte
	rBody = append(rBody, encodeInt(decodeInt(reqIDVal))...)
	rBody = append(rBody, encodeInt(0)...)
	rBody = append(rBody, encodeInt(0)...)
	rBody = append(rBody, encodeTLV(tagSequence, respVBs)...)
	rPDU := encodeTLV(tagGetResponse, rBody)
	srv.msgID = msgID - 1
	out, _, err := srv.buildV3(rPDU, a.cred.User, a.cred.auth(), a.cred.priv())
	if err != nil {
		return 0, nil, err
	}
	return copy(b, out), a.target, nil
}

func TestSNMPv3DiscoverAndPoll(t *testing.T) {
	cases := []struct {
		name string
		cred Credentials
	}{
		{"noAuthNoPriv", Credentials{Version: "v3", User: "monitor", AuthProto: "none", PrivProto: "none"}},
		{"authNoPriv SHA256", Credentials{Version: "v3", User: "monitor", AuthProto: "sha256", AuthPass: "auth-pass-1", PrivProto: "none"}},
		{"authPriv SHA256 AES256", Credentials{Version: "v3", User: "monitor", AuthProto: "sha256", AuthPass: "auth-pass-1", PrivProto: "aes256", PrivPass: "priv-pass-1"}},
		{"authPriv MD5 DES", Credentials{Version: "v3", User: "monitor", AuthProto: "md5", AuthPass: "auth-pass-1", PrivProto: "des", PrivPass: "priv-pass-1"}},
		{"authPriv SHA512 AES128", Credentials{Version: "v3", User: "monitor", AuthProto: "sha512", AuthPass: "auth-pass-1", PrivProto: "aes128", PrivPass: "priv-pass-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newV3Agent(48, tc.cred)
			client := newSNMPClient(a, a.target, tc.cred)
			ports, err := discoverWithClient(context.Background(), client, "10.0.0.1:161", 3*time.Second)
			if err != nil {
				t.Fatalf("v3 discover: %v", err)
			}
			if len(ports) != 48 {
				t.Fatalf("want 48 ports, got %d", len(ports))
			}
			for _, p := range ports {
				if p.NoIn || p.NoOut || p.OperStatus != 1 || p.InOctets != uint64(p.Index)*1_000_000 {
					t.Fatalf("incomplete v3 discovery: %+v", p)
				}
			}
			a2 := newV3Agent(48, tc.cred)
			polled, err := pollWithClient(context.Background(), newSNMPClient(a2, a2.target, tc.cred),
				transplantTargets(48), 3*time.Second)
			if err != nil {
				t.Fatalf("v3 poll: %v", err)
			}
			if len(polled) != 48 || polled[0].NoIn || polled[47].OutOctets != 48*2_000_000 {
				t.Fatalf("incomplete v3 poll: %d %+v", len(polled), polled)
			}
		})
	}
}

func TestSNMPv3WrongPasswordAndUser(t *testing.T) {
	good := Credentials{Version: "v3", User: "monitor", AuthProto: "sha256", AuthPass: "auth-pass-1", PrivProto: "aes128", PrivPass: "priv-pass-1"}
	bad := good
	bad.AuthPass = "wrong-pass-1"
	a := newV3Agent(4, good)
	_, err := discoverWithClient(context.Background(), newSNMPClient(a, a.target, bad), "10.0.0.1:161", time.Second)
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong auth password must fail plainly, got %v", err)
	}
	badUser := good
	badUser.User = "nobody"
	a2 := newV3Agent(4, good)
	_, err = discoverWithClient(context.Background(), newSNMPClient(a2, a2.target, badUser), "10.0.0.1:161", time.Second)
	if err == nil || !strings.Contains(err.Error(), "unknown user name") {
		t.Fatalf("unknown user must fail plainly, got %v", err)
	}
}

func TestValidateCredentials(t *testing.T) {
	if err := validateCredentials(Credentials{}); err != nil {
		t.Fatalf("empty credentials must default to v2c: %v", err)
	}
	bad := []Credentials{
		{Version: "v1"},
		{Version: "v3"},
		{Version: "v3", User: "u", AuthProto: "sha256", AuthPass: "short"},
		{Version: "v3", User: "u", AuthProto: "none", PrivProto: "aes128", PrivPass: "priv-pass-1"},
		{Version: "v3", User: "u", AuthProto: "md5", AuthPass: "auth-pass-1", PrivProto: "aes256", PrivPass: "priv-pass-1"},
	}
	for _, c := range bad {
		if err := validateCredentials(c); err == nil {
			t.Errorf("invalid credentials accepted: %+v", c)
		}
	}
}

func TestV3SecretsMaskedAndPreserved(t *testing.T) {
	m := New(t.TempDir() + "/portmon.json")
	d := DeviceConfig{ID: "sw1", Name: "core", Addr: "10.0.0.1", Enabled: true,
		SNMPVersion: "v3", V3User: "monitor", V3AuthProto: "sha256", V3AuthPass: "auth-pass-1",
		V3PrivProto: "aes256", V3PrivPass: "priv-pass-1"}
	if err := m.Save([]DeviceConfig{d}); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].V3AuthPass != secretMask || snap[0].V3PrivPass != secretMask || !snap[0].HasV3Auth || !snap[0].HasV3Priv {
		t.Fatalf("v3 secrets must be masked: %+v", snap)
	}
	// Saving the masked snapshot back keeps the real passwords.
	if err := m.Save([]DeviceConfig{snap[0].DeviceConfig}); err != nil {
		t.Fatal(err)
	}
	cred := m.ResolveCredentials("sw1", "", 0, Credentials{Version: "v3", User: "monitor", AuthProto: "sha256", AuthPass: secretMask, PrivProto: "aes256", PrivPass: secretMask})
	if cred.AuthPass != "auth-pass-1" || cred.PrivPass != "priv-pass-1" {
		t.Fatalf("masked v3 secrets lost: %+v", cred)
	}
	// Default stays v2c.
	if got := (DeviceConfig{}).Credentials().Version; got != "v2c" {
		t.Fatalf("default version = %q, want v2c", got)
	}
}

// RFC 3414 appendix A.3 test vectors for password-to-key localization.
func TestUSMKeyLocalizationVectors(t *testing.T) {
	engineID := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	md5Kul := localizeKey("md5", passwordToKey("md5", "maplesyrup"), engineID)
	if got := fmt.Sprintf("%x", md5Kul); got != "526f5eed9fcce26f8964c2930787d82b" {
		t.Fatalf("MD5 Kul = %s", got)
	}
	shaKul := localizeKey("sha1", passwordToKey("sha1", "maplesyrup"), engineID)
	if got := fmt.Sprintf("%x", shaKul); got != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Fatalf("SHA1 Kul = %s", got)
	}
}

// NIST SP 800-38A F.3.13/F.3.14 (CFB128-AES128), plus a trailing partial
// block: SNMP scoped PDUs are rarely a multiple of 16 bytes.
func TestCFB128MatchesNISTVectors(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	block, err := aes.NewCipher(unhex("2b7e151628aed2a6abf7158809cf4f3c"))
	if err != nil {
		t.Fatal(err)
	}
	iv := unhex("000102030405060708090a0b0c0d0e0f")
	plain := unhex("6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" +
		"30c81c46a35ce411e5fbc1191a0a52ef" + "f69f2445df4f9b17ad2b417be66c3710")
	want := unhex("3b3fd92eb72dad20333449f8e83cfb4a" + "c8a64537a0b3a93fcde3cdad9f1ce58b" +
		"26751f67a3cbb140b1808cf187a4f4df" + "c04b05357c5d1c0eeac4c66f9ff7f2e6")
	for _, n := range []int{64, 37, 16, 5, 0} {
		ct := cfb128(block, iv, plain[:n], false)
		if !bytes.Equal(ct, want[:n]) {
			t.Fatalf("encrypt %d bytes: %x, want %x", n, ct, want[:n])
		}
		if pt := cfb128(block, iv, want[:n], true); !bytes.Equal(pt, plain[:n]) {
			t.Fatalf("decrypt %d bytes: %x, want %x", n, pt, plain[:n])
		}
	}
	if !bytes.Equal(iv, unhex("000102030405060708090a0b0c0d0e0f")) {
		t.Fatal("cfb128 must not modify the caller's IV")
	}
}

// Only USM messages are parsed as USM: a datagram claiming another security
// model is stray, even when every other field lines up.
func TestParseV3RejectsNonUSMSecurityModel(t *testing.T) {
	a := newV3Agent(1, Credentials{Version: "v3", User: "u", AuthProto: "none", PrivProto: "none"})
	c := a.serverClient()
	pkt := a.report(42, "1.3.6.1.6.3.15.1.1.4.0") // usmStatsUnknownEngineIDs
	if _, _, _, err := c.parseV3(pkt, 42, 0); errors.Is(err, errStrayPacket) {
		t.Fatalf("the genuine USM report must parse: %v", err)
	}
	usm := []byte{0x02, 0x01, 0x03} // INTEGER 3, right after msgFlags
	i := bytes.Index(pkt, append([]byte{0x04, 0x01, 0x04}, usm...))
	if i < 0 {
		t.Fatalf("security model not found in %x", pkt)
	}
	bad := append([]byte(nil), pkt...)
	bad[i+5] = 0x02 // SNMPv2u
	if _, _, _, err := c.parseV3(bad, 42, 0); !errors.Is(err, errStrayPacket) {
		t.Fatalf("security model 2 accepted: %v", err)
	}
}

// noDeadlineConn refuses deadlines; nothing may be sent or read on it, since
// a read without a deadline could block the poller forever.
type noDeadlineConn struct {
	*v3Agent
	used bool
}

func (c *noDeadlineConn) SetDeadline(time.Time) error { return errors.New("deadline refused") }
func (c *noDeadlineConn) WriteTo([]byte, net.Addr) (int, error) {
	c.used = true
	return 0, errors.New("sent without a deadline")
}

func TestRoundTripStopsWhenDeadlineFails(t *testing.T) {
	a := newV3Agent(1, Credentials{Version: "v3", User: "u", AuthProto: "none", PrivProto: "none"})
	conn := &noDeadlineConn{v3Agent: a}
	c := newSNMPClient(conn, a.target, a.cred)
	_, _, _, err := c.roundTrip(context.Background(), []byte{0x30, 0x00}, time.Second, func(resp []byte) (int64, []varBind, bool, error) { return c.parseV3(resp, 1, 1) })
	if err == nil || !strings.Contains(err.Error(), "deadline refused") || conn.used {
		t.Fatalf("err=%v sent=%v, want the deadline error before anything is sent", err, conn.used)
	}
}

func TestSNMPv3RejectsDowngradedResponse(t *testing.T) {
	c := &snmpClient{
		cred: Credentials{
			Version:   "v3",
			User:      "ops",
			AuthProto: "sha256",
			AuthPass:  "authpass1234",
			PrivProto: "aes",
			PrivPass:  "privpass1234",
		},
		engineID:   []byte{0x80, 0x00, 0x00, 0x01, 0x02},
		boots:      5,
		engineTime: 100,
	}
	c.deriveKeys()
	wantMsgID, wantReqID := int32(42), int32(7)

	// Build a spoofed unauthenticated, unencrypted GetResponse with matching msgID/reqID.
	pduBody := append(encodeInt(int64(wantReqID)), encodeInt(0)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeTLV(tagSequence, nil)...)
	scoped := encodeTLV(tagSequence, append(append(encodeTLV(tagOctetString, c.engineID), encodeTLV(tagOctetString, nil)...), encodeTLV(tagGetResponse, pduBody)...))
	hdr := append(encodeInt(int64(wantMsgID)), encodeInt(1472)...)
	hdr = append(hdr, encodeTLV(tagOctetString, []byte{0x00})...) // flags = noAuthNoPriv
	hdr = append(hdr, encodeInt(3)...)
	sec := append(encodeTLV(tagOctetString, []byte{0xde, 0xad, 0xbe, 0xef}), encodeInt(99)...)
	sec = append(sec, encodeInt(999)...)
	sec = append(sec, encodeTLV(tagOctetString, []byte("ops"))...)
	sec = append(sec, encodeTLV(tagOctetString, nil)...)
	sec = append(sec, encodeTLV(tagOctetString, nil)...)
	msg := append(encodeInt(3), encodeTLV(tagSequence, hdr)...)
	msg = append(msg, encodeTLV(tagOctetString, encodeTLV(tagSequence, sec))...)
	msg = append(msg, scoped...)
	pkt := encodeTLV(tagSequence, msg)

	if _, _, _, err := c.parseV3(pkt, wantMsgID, wantReqID); err == nil {
		t.Fatal("expected downgraded unauthenticated GetResponse to be rejected")
	}
	if !bytes.Equal(c.engineID, []byte{0x80, 0x00, 0x00, 0x01, 0x02}) || c.boots != 5 || c.engineTime != 100 {
		t.Fatalf("engine state must not be overwritten by unauthenticated response: id=%x boots=%d time=%d", c.engineID, c.boots, c.engineTime)
	}
}

// A PDU full of zero bytes must not attract the MAC: the zeroed authParams
// placeholder is located by offset, never by searching for a zero run, which
// would find the payload's zeros (later in the packet) and sign there instead.
func TestBuildV3MACLandsInAuthParamsWithZeroPayload(t *testing.T) {
	for _, proto := range []string{"md5", "sha1", "sha256", "sha512"} {
		t.Run(proto, func(t *testing.T) {
			c := &snmpClient{
				cred: Credentials{
					Version:   "v3",
					User:      "monitor",
					AuthProto: proto,
					AuthPass:  "auth-pass-1",
					PrivProto: "none",
				},
				engineID:   []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x01, 0x02, 0x03},
				boots:      7,
				engineTime: 4242,
			}
			c.deriveKeys()
			pkt, _, err := c.buildV3(make([]byte, 64), "monitor", true, false)
			if err != nil {
				t.Fatal(err)
			}
			// The 64 zero payload bytes close the packet and must stay zero.
			if tail := pkt[len(pkt)-64:]; !bytes.Equal(tail, make([]byte, 64)) {
				t.Fatalf("MAC overwrote the zero payload: tail %x", tail)
			}
			// Walk to msgAuthoritativeEngineBoots..msgUserName, then authParams.
			_, msg, _, err := readTLV(pkt)
			if err != nil {
				t.Fatal(err)
			}
			_, _, rest, _ := readTLV(msg) // version
			_, _, rest, _ = readTLV(rest) // global header
			_, secOuter, _, _ := readTLV(rest)
			_, sec, _, _ := readTLV(secOuter)
			for i := 0; i < 4; i++ { // engineID, boots, time, user
				_, _, sec, _ = readTLV(sec)
			}
			_, authVal, _, _ := readTLV(sec)
			_, truncLen, _ := authHash(proto)
			if len(authVal) != truncLen {
				t.Fatalf("authParams length = %d, want %d", len(authVal), truncLen)
			}
			if bytes.Equal(authVal, make([]byte, truncLen)) {
				t.Fatal("authParams left zero: MAC was written somewhere else")
			}
			// authVal is a subslice of pkt; the capacity difference is its offset.
			idx := cap(pkt) - cap(authVal)
			if idx < 0 || idx+truncLen > len(pkt) {
				t.Fatalf("authParams offset %d out of packet of %d bytes", idx, len(pkt))
			}
			zeroed := append([]byte{}, pkt...)
			for i := 0; i < truncLen; i++ {
				zeroed[idx+i] = 0
			}
			hf, _, _ := authHash(proto)
			mac := hmac.New(hf, c.authKey)
			mac.Write(zeroed)
			if !hmac.Equal(mac.Sum(nil)[:truncLen], authVal) {
				t.Fatal("MAC in authParams does not verify over the zeroed packet")
			}
		})
	}
}
