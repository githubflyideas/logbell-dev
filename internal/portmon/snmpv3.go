package portmon

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"strings"
	"time"
)

// Credentials selects SNMPv2c (the default) or SNMPv3 USM for one device.
type Credentials struct {
	Version   string `json:"snmp_version,omitempty"` // "v2c" (default) or "v3"
	Community string `json:"community,omitempty"`
	User      string `json:"v3_user,omitempty"`
	AuthProto string `json:"v3_auth_proto,omitempty"` // none, md5, sha1, sha224, sha256, sha384, sha512
	AuthPass  string `json:"v3_auth_pass,omitempty"`
	PrivProto string `json:"v3_priv_proto,omitempty"` // none, des, aes128, aes192, aes256
	PrivPass  string `json:"v3_priv_pass,omitempty"`
}

func (c *Credentials) normalize() {
	c.Version = strings.ToLower(strings.TrimSpace(c.Version))
	if c.Version == "" || c.Version == "2c" || c.Version == "2" {
		c.Version = "v2c"
	}
	if c.Version == "3" {
		c.Version = "v3"
	}
	c.User = strings.TrimSpace(c.User)
	c.AuthProto = strings.ToLower(strings.TrimSpace(c.AuthProto))
	c.PrivProto = strings.ToLower(strings.TrimSpace(c.PrivProto))
	if c.Version == "v3" {
		if c.AuthProto == "" {
			c.AuthProto = "sha256"
		}
		if c.PrivProto == "" {
			c.PrivProto = "none"
		}
	}
}

func authHash(proto string) (func() hash.Hash, int, bool) {
	switch proto {
	case "md5":
		return md5.New, 12, true
	case "sha1", "sha":
		return sha1.New, 12, true
	case "sha224":
		return sha256.New224, 16, true
	case "sha256":
		return sha256.New, 24, true
	case "sha384":
		return sha512.New384, 32, true
	case "sha512":
		return sha512.New, 48, true
	}
	return nil, 0, false
}

func privKeyLen(proto string) (int, bool) {
	switch proto {
	case "des":
		return 16, true
	case "aes128":
		return 16, true
	case "aes192":
		return 24, true
	case "aes256":
		return 32, true
	}
	return 0, false
}

func validateCredentials(c Credentials) error {
	c.normalize()
	switch c.Version {
	case "v2c":
		return validateCommunity(c.Community)
	case "v3":
	default:
		return fmt.Errorf("invalid SNMP version: %q (v2c or v3)", c.Version)
	}
	if c.User == "" {
		return errors.New("SNMPv3 requires a user name")
	}
	if len(c.User) > 64 {
		return errors.New("the SNMPv3 user name is too long (at most 64 bytes)")
	}
	for _, r := range c.User {
		if r < 0x20 || r == 0x7f {
			return errors.New("the SNMPv3 user name must not contain control characters")
		}
	}
	if c.AuthProto != "none" {
		h, _, ok := authHash(c.AuthProto)
		if !ok {
			return fmt.Errorf("invalid SNMPv3 authentication protocol: %q", c.AuthProto)
		}
		if len(c.AuthPass) < 8 {
			return errors.New("the SNMPv3 authentication password needs at least 8 characters")
		}
		if len(c.AuthPass) > 255 {
			return errors.New("the SNMPv3 authentication password is too long (at most 255 bytes)")
		}
		_ = h
	}
	if c.PrivProto != "none" {
		need, ok := privKeyLen(c.PrivProto)
		if !ok {
			return fmt.Errorf("invalid SNMPv3 privacy protocol: %q", c.PrivProto)
		}
		if c.AuthProto == "none" {
			return errors.New("SNMPv3 privacy requires authentication")
		}
		if len(c.PrivPass) < 8 {
			return errors.New("the SNMPv3 privacy password needs at least 8 characters")
		}
		if len(c.PrivPass) > 255 {
			return errors.New("the SNMPv3 privacy password is too long (at most 255 bytes)")
		}
		h, _, _ := authHash(c.AuthProto)
		if h().Size() < need {
			return fmt.Errorf("SNMPv3 %s needs a stronger authentication protocol to derive its key; use SHA256 or higher", strings.ToUpper(c.PrivProto))
		}
	}
	return nil
}

func (c Credentials) auth() bool {
	return c.Version == "v3" && c.AuthProto != "none" && c.AuthProto != ""
}
func (c Credentials) priv() bool { return c.auth() && c.PrivProto != "none" && c.PrivProto != "" }

// passwordToKey is the USM password-to-key algorithm (RFC 3414 A.2):
// hash the password repeated to one megabyte.
func passwordToKey(proto, pass string) []byte {
	hf, _, _ := authHash(proto)
	h := hf()
	if pass == "" {
		return h.Sum(nil) // validateCredentials refuses it
	}
	const total = 1048576
	block := []byte(strings.Repeat(pass, 4096/len(pass)+1)) // whole repetitions, so that blocks can follow each other
	left := total
	for ; left >= len(block); left -= len(block) {
		h.Write(block)
	}
	h.Write(block[:left])
	return h.Sum(nil)
}

func localizeKey(proto string, ku, engineID []byte) []byte {
	hf, _, _ := authHash(proto)
	h := hf()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

const (
	tagReport = 0xa8
	oidUSM    = "1.3.6.1.6.3.15.1.1."
)

var usmReportNames = map[string]string{
	oidUSM + "1.0": "the device does not support this SNMPv3 security level",
	oidUSM + "2.0": "SNMPv3 not in time window",
	oidUSM + "3.0": "SNMPv3 unknown user name",
	oidUSM + "4.0": "SNMPv3 unknown engine ID",
	oidUSM + "5.0": "SNMPv3 authentication failed (wrong protocol or password)",
	oidUSM + "6.0": "SNMPv3 decryption failed (wrong privacy protocol or password)",
}

// snmpClient carries one UDP socket plus, for v3, the discovered engine
// and localized keys. One client serves one discover or poll operation.
type snmpClient struct {
	conn   net.PacketConn
	target net.Addr
	cred   Credentials

	engineID   []byte
	boots      int32
	engineTime int32
	msgID      int32
	authKey    []byte
	privKey    []byte
	buf        []byte
}

func newSNMPClient(conn net.PacketConn, target net.Addr, cred Credentials) *snmpClient {
	cred.normalize()
	if cred.Version == "v2c" && cred.Community == "" {
		cred.Community = "public"
	}
	return &snmpClient{conn: conn, target: target, cred: cred,
		msgID: int32(time.Now().UnixNano() & 0x7fffffff), buf: make([]byte, 65535)}
}

func buildPDU(pduTag byte, reqID int32, field2 int, oids []string) ([]byte, error) {
	var vbBuf []byte
	for _, oid := range oids {
		encOID, err := encodeOID(oid)
		if err != nil {
			return nil, err
		}
		vbBuf = append(vbBuf, encodeTLV(tagSequence, append(encOID, encodeTLV(tagNull, nil)...))...)
	}
	var body []byte
	body = append(body, encodeInt(int64(reqID))...)
	body = append(body, encodeInt(0)...)
	body = append(body, encodeInt(int64(field2))...)
	body = append(body, encodeTLV(tagSequence, vbBuf)...)
	return encodeTLV(pduTag, body), nil
}

// parsePDU parses a GetResponse/Report PDU body.
func parsePDU(pduTag byte, pdu []byte, wantReqID int32) (int64, []varBind, error) {
	rt, reqVal, rest, err := readTLV(pdu)
	if err != nil || rt != tagInteger || len(reqVal) > 5 {
		return 0, nil, errors.New("invalid SNMP request-id")
	}
	if pduTag == tagGetResponse && decodeInt(reqVal) != int64(wantReqID) {
		return 0, nil, errors.New("SNMP request-id mismatch")
	}
	et, esVal, rest, err := readTLV(rest)
	if err != nil || et != tagInteger || len(esVal) > 4 {
		return 0, nil, errors.New("invalid SNMP error-status")
	}
	errStatus := decodeInt(esVal)
	if _, _, rest, err = readTLV(rest); err != nil {
		return 0, nil, err
	}
	vbTag, vbList, _, err := readTLV(rest)
	if err != nil || vbTag != tagSequence {
		return 0, nil, errors.New("invalid varbind list")
	}
	var vbs []varBind
	for len(vbList) > 0 {
		if len(vbs) >= 512 {
			return 0, nil, errors.New("too many varbinds in SNMP response")
		}
		t, item, next, err := readTLV(vbList)
		if err != nil || t != tagSequence {
			return 0, nil, errors.New("invalid varbind")
		}
		vbList = next
		ot, ov, restItem, err := readTLV(item)
		if err != nil || ot != tagOID {
			return 0, nil, errors.New("invalid varbind OID")
		}
		oid, err := decodeOID(ov)
		if err != nil {
			return 0, nil, err
		}
		vt, vv, _, err := readTLV(restItem)
		if err != nil {
			return 0, nil, err
		}
		if (vt == tagInteger || vt == tagCounter32 || vt == tagGauge32 || vt == tagTimeTicks) && len(vv) > 5 {
			return 0, nil, errors.New("oversized SNMP integer")
		}
		if vt == tagCounter64 && len(vv) > 9 {
			return 0, nil, errors.New("oversized SNMP counter64")
		}
		vb := varBind{oid: oid, tag: vt}
		switch vt {
		case tagInteger:
			vb.iVal = decodeInt(vv)
			vb.uVal = uint64(vb.iVal)
		case tagCounter32, tagGauge32, tagTimeTicks, tagCounter64:
			vb.uVal = decodeUint(vv)
			vb.iVal = int64(vb.uVal)
		case tagOctetString:
			vb.sVal = cleanString(string(vv))
		case tagNoSuchObj, tagNoSuchInst, tagEndOfMib:
			vb.noVal = true
		}
		vbs = append(vbs, vb)
	}
	return errStatus, vbs, nil
}

// exchange sends one PDU and waits for its response, handling v3 engine
// discovery and time-window resync transparently.
func (c *snmpClient) exchange(ctx context.Context, pduTag byte, reqID int32, field2 int, oids []string, timeout time.Duration) (int64, []varBind, error) {
	pdu, err := buildPDU(pduTag, reqID, field2, oids)
	if err != nil {
		return 0, nil, err
	}
	if c.cred.Version != "v3" {
		var msg []byte
		msg = append(msg, encodeInt(1)...)
		msg = append(msg, encodeTLV(tagOctetString, []byte(c.cred.Community))...)
		msg = append(msg, pdu...)
		pkt := encodeTLV(tagSequence, msg)
		es, vbs, _, err := c.roundTrip(ctx, pkt, timeout, func(resp []byte) (int64, []varBind, bool, error) {
			es, vbs, err := parseSNMPResponse(resp, reqID, c.cred.Community)
			if err != nil {
				return 0, nil, false, errStrayPacket
			}
			return es, vbs, false, nil
		})
		return es, vbs, err
	}
	if len(c.engineID) == 0 {
		if err := c.discoverEngine(ctx, timeout); err != nil {
			return 0, nil, err
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		pkt, msgID, err := c.buildV3(pdu, c.cred.User, c.cred.auth(), c.cred.priv())
		if err != nil {
			return 0, nil, err
		}
		es, vbs, retry, err := c.roundTrip(ctx, pkt, timeout, func(resp []byte) (int64, []varBind, bool, error) {
			return c.parseV3(resp, msgID, reqID)
		})
		if !retry {
			return es, vbs, err
		}
	}
	return 0, nil, errors.New("SNMPv3 time window synchronization failed")
}

func (c *snmpClient) roundTrip(ctx context.Context, pkt []byte, timeout time.Duration,
	parse func([]byte) (int64, []varBind, bool, error)) (int64, []varBind, bool, error) {
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		return 0, nil, false, err // without a deadline the read below could block forever
	}
	if _, err := c.conn.WriteTo(pkt, c.target); err != nil {
		return 0, nil, false, err
	}
	for attempts := 0; attempts < 16; attempts++ {
		n, from, err := c.conn.ReadFrom(c.buf)
		if err != nil {
			return 0, nil, false, err
		}
		if from.String() != c.target.String() {
			continue
		}
		es, vbs, retry, err := parse(c.buf[:n])
		if err != nil && !retry {
			// A Report with a real USM error is final; parse errors that
			// look like stray/late datagrams are discarded by parseV3
			// returning retry=false with a sentinel.
			if errors.Is(err, errStrayPacket) {
				continue
			}
			return 0, nil, false, err
		}
		return es, vbs, retry, err
	}
	return 0, nil, false, errors.New("SNMP response mismatch (request ID)")
}

var errStrayPacket = errors.New("stray SNMP packet")

func (c *snmpClient) discoverEngine(ctx context.Context, timeout time.Duration) error {
	pdu, err := buildPDU(tagGetRequest, 1, 0, []string{"1.3.6.1.2.1.1.3.0"})
	if err != nil {
		return err
	}
	pkt, msgID, err := c.buildV3(pdu, "", false, false)
	if err != nil {
		return err
	}
	_, _, _, err = c.roundTrip(ctx, pkt, timeout, func(resp []byte) (int64, []varBind, bool, error) {
		// Discovery replies are Reports (unknown engine ID) carrying the
		// authoritative engineID/boots/time in the security parameters.
		es, vbs, retry, err := c.parseV3(resp, msgID, 1)
		if len(c.engineID) > 0 {
			return es, vbs, false, nil
		}
		return es, vbs, retry, err
	})
	if err != nil {
		return err
	}
	if len(c.engineID) == 0 {
		return errors.New("SNMPv3 discovery failed: the device returned no engine ID (check the address and UDP 161)")
	}
	c.deriveKeys()
	return nil
}

func (c *snmpClient) deriveKeys() {
	c.authKey, c.privKey = nil, nil
	if c.cred.auth() {
		c.authKey = localizeKey(c.cred.AuthProto, passwordToKey(c.cred.AuthProto, c.cred.AuthPass), c.engineID)
	}
	if c.cred.priv() {
		need, _ := privKeyLen(c.cred.PrivProto)
		k := localizeKey(c.cred.AuthProto, passwordToKey(c.cred.AuthProto, c.cred.PrivPass), c.engineID)
		c.privKey = k[:need]
	}
}

// buildV3 wraps a PDU in an SNMPv3 message. Returns packet and msgID.
func (c *snmpClient) buildV3(pdu []byte, user string, auth, priv bool) ([]byte, int32, error) {
	c.msgID++
	msgID := c.msgID
	flags := byte(0x04) // reportable
	if auth {
		flags |= 0x01
	}
	if priv {
		flags |= 0x03
	}
	var hdr []byte
	hdr = append(hdr, encodeInt(int64(msgID))...)
	hdr = append(hdr, encodeInt(65507)...)
	hdr = append(hdr, encodeTLV(tagOctetString, []byte{flags})...)
	hdr = append(hdr, encodeInt(3)...) // USM
	globalHdr := encodeTLV(tagSequence, hdr)

	_, truncLen, _ := authHash(c.cred.AuthProto)
	authParams := make([]byte, 0)
	if auth {
		authParams = make([]byte, truncLen)
	}
	var privParams []byte
	scoped := c.scopedPDU(pdu)
	if priv {
		enc, salt, err := c.encrypt(scoped)
		if err != nil {
			return nil, 0, err
		}
		scoped = encodeTLV(tagOctetString, enc)
		privParams = salt
	}
	var sec []byte
	sec = append(sec, encodeTLV(tagOctetString, c.engineID)...)
	sec = append(sec, encodeInt(int64(c.boots))...)
	sec = append(sec, encodeInt(int64(c.engineTime))...)
	sec = append(sec, encodeTLV(tagOctetString, []byte(user))...)
	// Track the authParams value offset as the message is assembled: the
	// placeholder is a run of zero bytes, and searching the finished packet
	// for it can land on zero bytes inside the payload instead.
	authTLV := encodeTLV(tagOctetString, authParams)
	authOffInSec := len(sec) + len(authTLV) - len(authParams)
	sec = append(sec, authTLV...)
	sec = append(sec, encodeTLV(tagOctetString, privParams)...)
	secSeq := encodeTLV(tagSequence, sec)
	secParams := encodeTLV(tagOctetString, secSeq)
	authOffInSecParams := len(secParams) - len(secSeq) + len(secSeq) - len(sec) + authOffInSec

	var msg []byte
	msg = append(msg, encodeInt(3)...)
	msg = append(msg, globalHdr...)
	secParamsOffInMsg := len(msg)
	msg = append(msg, secParams...)
	msg = append(msg, scoped...)
	pkt := encodeTLV(tagSequence, msg)
	if auth {
		idx := len(pkt) - len(msg) + secParamsOffInMsg + authOffInSecParams
		if idx < 0 || idx+truncLen > len(pkt) {
			return nil, 0, errors.New("SNMPv3 auth placeholder lost")
		}
		hf, _, _ := authHash(c.cred.AuthProto)
		mac := hmac.New(hf, c.authKey)
		mac.Write(pkt)
		copy(pkt[idx:idx+truncLen], mac.Sum(nil)[:truncLen])
	}
	return pkt, msgID, nil
}

func (c *snmpClient) scopedPDU(pdu []byte) []byte {
	var body []byte
	body = append(body, encodeTLV(tagOctetString, c.engineID)...)
	body = append(body, encodeTLV(tagOctetString, nil)...) // contextName
	body = append(body, pdu...)
	return encodeTLV(tagSequence, body)
}

func (c *snmpClient) encrypt(plain []byte) ([]byte, []byte, error) {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	if c.cred.PrivProto == "des" {
		block, err := des.NewCipher(c.privKey[:8])
		if err != nil {
			return nil, nil, err
		}
		iv := make([]byte, 8)
		for i := 0; i < 8; i++ {
			iv[i] = c.privKey[8+i] ^ salt[i]
		}
		pad := 8 - len(plain)%8
		padded := append(append([]byte{}, plain...), make([]byte, pad)...)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		return out, salt, nil
	}
	block, err := aes.NewCipher(c.privKey)
	if err != nil {
		return nil, nil, err
	}
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:4], uint32(c.boots))
	binary.BigEndian.PutUint32(iv[4:8], uint32(c.engineTime))
	copy(iv[8:], salt)
	return cfb128(block, iv, plain, false), salt, nil
}

func (c *snmpClient) decrypt(data, salt []byte, boots, engineTime int32) ([]byte, error) {
	if c.cred.PrivProto == "des" {
		if len(salt) != 8 || len(data)%8 != 0 {
			return nil, errors.New("SNMPv3 DES decryption failed")
		}
		block, err := des.NewCipher(c.privKey[:8])
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		for i := 0; i < 8; i++ {
			iv[i] = c.privKey[8+i] ^ salt[i]
		}
		out := make([]byte, len(data))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
		return out, nil
	}
	if len(salt) != 8 {
		return nil, errors.New("SNMPv3 AES decryption failed")
	}
	block, err := aes.NewCipher(c.privKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
	binary.BigEndian.PutUint32(iv[4:8], uint32(engineTime))
	copy(iv[8:], salt)
	return cfb128(block, iv, data, true), nil
}

// cfb128 is full-block CFB (NIST SP 800-38A section 6.3, segment size 128),
// the mode RFC 3826 prescribes for SNMPv3 AES privacy. The standard library
// deprecated its CFB in favour of AEAD modes, which the protocol cannot use;
// the mode is a few lines over the block cipher. A trailing partial block
// uses the leading bytes of the last keystream block.
func cfb128(block cipher.Block, iv, in []byte, decrypt bool) []byte {
	out := make([]byte, len(in))
	reg := append([]byte(nil), iv...)
	ks := make([]byte, block.BlockSize())
	for off := 0; off < len(in); off += len(ks) {
		block.Encrypt(ks, reg)
		n := copy(reg, in[off:]) // ciphertext feeds the register: the input when decrypting
		for i := 0; i < n; i++ {
			out[off+i] = in[off+i] ^ ks[i]
		}
		if !decrypt {
			copy(reg, out[off:off+n])
		}
	}
	return out
}

// parseV3 parses an SNMPv3 response. retry=true means a Report asked for
// engine/time resync and the caller should resend.
func (c *snmpClient) parseV3(pkt []byte, wantMsgID, wantReqID int32) (int64, []varBind, bool, error) {
	tag, msg, _, err := readTLV(pkt)
	if err != nil || tag != tagSequence {
		return 0, nil, false, errStrayPacket
	}
	vt, verVal, rest, err := readTLV(msg)
	if err != nil || vt != tagInteger || decodeInt(verVal) != 3 {
		return 0, nil, false, errStrayPacket
	}
	ht, hdr, rest, err := readTLV(rest)
	if err != nil || ht != tagSequence {
		return 0, nil, false, errStrayPacket
	}
	mt, msgIDVal, hdrRest, err := readTLV(hdr)
	if err != nil || mt != tagInteger || decodeInt(msgIDVal) != int64(wantMsgID) {
		return 0, nil, false, errStrayPacket
	}
	if _, _, hdrRest, err = readTLV(hdrRest); err != nil { // msgMaxSize
		return 0, nil, false, errStrayPacket
	}
	ft, flagsVal, hdrRest, err := readTLV(hdrRest)
	if err != nil || ft != tagOctetString || len(flagsVal) != 1 {
		return 0, nil, false, errStrayPacket
	}
	flags := flagsVal[0]
	// msgSecurityModel (RFC 3412): only USM (3) carries the parameters parsed below.
	if smt, smVal, _, err := readTLV(hdrRest); err != nil || smt != tagInteger || decodeInt(smVal) != 3 {
		return 0, nil, false, errStrayPacket
	}
	st, secOuter, rest, err := readTLV(rest)
	if err != nil || st != tagOctetString {
		return 0, nil, false, errStrayPacket
	}
	sect, sec, _, err := readTLV(secOuter)
	if err != nil || sect != tagSequence {
		return 0, nil, false, errStrayPacket
	}
	et, engineID, sec, err := readTLV(sec)
	if err != nil || et != tagOctetString || len(engineID) > 64 {
		return 0, nil, false, errStrayPacket
	}
	bt, bootsVal, sec, err := readTLV(sec)
	if err != nil || bt != tagInteger {
		return 0, nil, false, errStrayPacket
	}
	tt, timeVal, sec, err := readTLV(sec)
	if err != nil || tt != tagInteger {
		return 0, nil, false, errStrayPacket
	}
	ut, userVal, sec, err := readTLV(sec)
	if err != nil || ut != tagOctetString {
		return 0, nil, false, errStrayPacket
	}
	at, authVal, sec, err := readTLV(sec)
	if err != nil || at != tagOctetString {
		return 0, nil, false, errStrayPacket
	}
	pt, privVal, _, err := readTLV(sec)
	if err != nil || pt != tagOctetString {
		return 0, nil, false, errStrayPacket
	}
	boots, engineTime := int32(decodeInt(bootsVal)), int32(decodeInt(timeVal))

	// Verify authentication before trusting anything else. The auth
	// parameters sit inside the packet; zero them at their exact slice
	// offset (avoiding LastIndex collisions with encrypted payload bytes).
	// authVal is a subslice of pkt sharing its backing array end, so the
	// capacity difference is its offset in pkt.
	authed := false
	if c.cred.auth() && flags&0x01 != 0 && len(c.authKey) > 0 {
		_, truncLen, _ := authHash(c.cred.AuthProto)
		if len(authVal) != truncLen {
			return 0, nil, false, errors.New("SNMPv3 authentication failed (wrong length of response authentication parameters)")
		}
		idx := cap(pkt) - cap(authVal)
		if idx < 0 || idx+truncLen > len(pkt) {
			return 0, nil, false, errStrayPacket
		}
		zeroed := append([]byte{}, pkt...)
		for i := 0; i < truncLen; i++ {
			zeroed[idx+i] = 0
		}
		hf, _, _ := authHash(c.cred.AuthProto)
		mac := hmac.New(hf, c.authKey)
		mac.Write(zeroed)
		if !hmac.Equal(mac.Sum(nil)[:truncLen], authVal) {
			return 0, nil, false, errors.New("SNMPv3 authentication failed (response verification)")
		}
		authed = true
	}

	// Learn / refresh authoritative engine state only from an authenticated
	// response (or when no auth is configured). Unauthenticated Reports
	// below still refresh, as discovery and time resync depend on them.
	refreshEngine := func() {
		if len(engineID) > 0 && !bytes.Equal(engineID, c.engineID) {
			c.engineID = append([]byte{}, engineID...)
			c.deriveKeys()
		}
		c.boots, c.engineTime = boots, engineTime
	}
	if authed || !c.cred.auth() {
		refreshEngine()
	}

	var scoped []byte
	if flags&0x02 != 0 {
		ot, enc, _, err := readTLV(rest)
		if err != nil || ot != tagOctetString {
			return 0, nil, false, errStrayPacket
		}
		scoped, err = c.decrypt(enc, privVal, boots, engineTime)
		if err != nil {
			return 0, nil, false, err
		}
	} else {
		scoped = rest
	}
	sct, scopedBody, _, err := readTLV(scoped)
	if err != nil || sct != tagSequence {
		return 0, nil, false, errStrayPacket
	}
	if _, _, scopedBody, err = readTLV(scopedBody); err != nil { // contextEngineID
		return 0, nil, false, errStrayPacket
	}
	if _, _, scopedBody, err = readTLV(scopedBody); err != nil { // contextName
		return 0, nil, false, errStrayPacket
	}
	pduTag, pdu, _, err := readTLV(scopedBody)
	if err != nil || (pduTag != tagGetResponse && pduTag != tagReport) {
		return 0, nil, false, errStrayPacket
	}
	es, vbs, err := parsePDU(pduTag, pdu, wantReqID)
	if err != nil {
		return 0, nil, false, errStrayPacket
	}
	if pduTag == tagReport {
		if len(vbs) > 0 {
			oid := vbs[0].oid
			if oid == oidUSM+"2.0" || oid == oidUSM+"4.0" {
				refreshEngine()
				return 0, nil, true, nil // resync and resend
			}
			if name, ok := usmReportNames[oid]; ok {
				return 0, nil, false, errors.New(name)
			}
			return 0, nil, false, fmt.Errorf("SNMPv3 device reported error %s", oid)
		}
		refreshEngine()
		return 0, nil, true, nil
	}
	// Reject downgraded plaintext / unauthenticated normal responses.
	if c.cred.auth() && !authed {
		return 0, nil, false, errors.New("SNMPv3 security downgrade: the device returned an unauthenticated response")
	}
	if c.cred.priv() && flags&0x02 == 0 {
		return 0, nil, false, errors.New("SNMPv3 security downgrade: the device returned an unencrypted response")
	}
	if c.cred.auth() && string(userVal) != c.cred.User {
		return 0, nil, false, errStrayPacket
	}
	return es, vbs, false, nil
}
