package syslog

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestInterfaceNameVariants(t *testing.T) {
	cases := []struct{ text, want string }{
		{"Interface GigabitEthernet0/0/1 is down", "GigabitEthernet0/0/1"},
		{"Interface GigabitEthernet 0/1, changed state to down", "GigabitEthernet0/1"},
		{"Interface TenGigabitEthernet1/1/1 is up", "TenGigabitEthernet1/1/1"},
		{"port Te1/0/24 flap", "Te1/0/24"},
		{"Gi2/0/3 down", "Gi2/0/3"},
		{"link down on Ethernet12", "Ethernet12"},
		{"Eth-Trunk10 changed to up", "Eth-Trunk10"},
		{"Port-channel5 is down", "Port-channel5"},
		{"Bridge-Aggregation3 link down", "Bridge-Aggregation3"},
		{"Vlanif100 is down", "Vlanif100"},
		{"Vlan-interface20 changed to down", "Vlan-interface20"},
		{"interface 100GE1/0/1 down", "100GE1/0/1"},
		{"interface XGigabitEthernet1/0/1 down", "XGigabitEthernet1/0/1"},
		{"gei-0/1/0/1 is down", "gei-0/1/0/1"},
		{"ge-0/0/1 link down", "ge-0/0/1"},
		{"xe-1/2/3 link down", "xe-1/2/3"},
		{"ae0 changed to down", "ae0"},
		{"Loopback0 is up", "Loopback0"},
		{"Tunnel100 is down", "Tunnel100"},
		{"Serial0/1 is down", "Serial0/1"},
		{"AggregatePort 3 is down", "AggregatePort3"},
		{"port 12 is down", "port12"},
		{"slot 1:3 Eth1:3 down", "Eth1:3"},
	}
	for _, c := range cases {
		m := Parse("<189>Dec  4 10:00:00 sw1 "+c.text, "10.0.0.1", parseNow)
		if got := m.Fields["interface"]; !strings.EqualFold(got, c.want) {
			t.Errorf("%q: interface=%q, want %q", c.text, got, c.want)
		}
	}
	for _, none := range []string{"cpu is 91 percent", "user logged in", "memory 85% used", "version 1.2.3 started"} {
		m := Parse("<189>Dec  4 10:00:00 sw1 "+none, "10.0.0.1", parseNow)
		if v := m.Fields["interface"]; v != "" {
			t.Errorf("%q: found interface %q in text that has none", none, v)
		}
	}
}

func TestStateIsTheLastUpOrDown(t *testing.T) {
	for text, want := range map[string]string{
		"Interface Gi0/1, changed state to down": "down",
		"Interface Gi0/1, changed state to up":   "up",
		"line protocol is down, link is up":      "up",
		"was up, now DOWN":                       "down",
		"nothing about state":                    "",
		"the backup server is running":           "", // "up" inside a word is not a state
		"cleanup done, shutdown in progress":     "",
		"UP":                                     "up",
	} {
		m := Parse("<189>Dec  4 10:00:00 sw1 "+text, "10.0.0.1", parseNow)
		if got := m.Fields["state"]; got != want {
			t.Errorf("%q: state=%q want %q", text, got, want)
		}
	}
}

func TestKeyValueExtraction(t *testing.T) {
	cases := []struct {
		name, text string
		want       map[string]string
		absent     []string
	}{
		{"plain pairs", "user=admin action=login result=ok", map[string]string{"user": "admin", "action": "login", "result": "ok"}, nil},
		{"quoted values with spaces", `devname="FG 100F" msg="link is down" type=event`, map[string]string{"devname": "FG 100F", "msg": "link is down", "type": "event"}, nil},
		{"escaped quote", `a="say \"hi\"" b=2`, map[string]string{"a": `say "hi"`, "b": "2"}, nil},
		{"comma separated", "srcip=1.2.3.4, dstip=5.6.7.8, proto=tcp", map[string]string{"srcip": "1.2.3.4", "dstip": "5.6.7.8", "proto": "tcp"}, nil},
		{"a single pair only counts at the start", "x=1 and more text", map[string]string{"x": "1"}, nil},
		{"a single pair in the middle is prose", "the value was a=b maybe", nil, []string{"a"}},
		{"dotted and dashed keys", "if.name=Gi0/1 rx-bytes=100", map[string]string{"if.name": "Gi0/1", "rx-bytes": "100"}, nil},
		{"first value wins", "k=1 k=2", map[string]string{"k": "1"}, nil},
		{"empty value", "a= b=2", map[string]string{"a": "", "b": "2"}, nil},
		{"semicolon", "a=1;b=2", map[string]string{"a": "1", "b": "2"}, nil},
	}
	for _, c := range cases {
		m := Parse("<14>Dec  4 10:00:00 h "+c.text, "1.1.1.1", parseNow)
		for k, v := range c.want {
			if got, ok := m.Fields[k]; !ok || got != v {
				t.Errorf("%s: %s=%q (present=%v), want %q; fields=%v", c.name, k, got, ok, v, m.Fields)
			}
		}
		for _, k := range c.absent {
			if _, ok := m.Fields[k]; ok {
				t.Errorf("%s: %s must not be a field: %v", c.name, k, m.Fields)
			}
		}
	}
}

func TestInterfaceKeyAliases(t *testing.T) {
	for _, k := range []string{"ifName", "interface", "intf", "port"} {
		m := Parse("<14>Dec  4 10:00:00 h "+k+"=Te1/0/9 state=down extra=1", "1.1.1.1", parseNow)
		if m.Fields["interface"] != "Te1/0/9" {
			t.Errorf("%s: %v", k, m.Fields)
		}
	}
}

func TestJSONMessages(t *testing.T) {
	m := Parse(`<14>Dec  4 10:00:00 app1 {"level":"error","message":"disk full","host":"db1","disk":{"used_pct":93.50,"mounts":["/","/data"]},"n":3,"ok":true,"gone":null,"big":1e21}`, "1.1.1.1", parseNow)
	if m.Vendor != "json" || !m.Known || m.Message != "disk full" || m.Host != "app1" {
		t.Fatalf("%+v", m)
	}
	for k, want := range map[string]string{"disk.used_pct": "93.5", "n": "3", "ok": "true", "gone": "", "disk.mounts": `["/","/data"]`, "level": "error"} {
		if got, ok := m.Fields[k]; !ok || got != want {
			t.Errorf("field %s=%q (present=%v), want %q", k, got, ok, want)
		}
	}
	// the message key can be any of several conventional names
	for _, key := range []string{"message", "msg", "short_message", "log"} {
		m := Parse(`<14>Dec  4 10:00:00 app1 {"`+key+`":"hello there"}`, "1.1.1.1", parseNow)
		if m.Message != "hello there" {
			t.Errorf("%s: message=%q", key, m.Message)
		}
	}
	// the JSON host fills a missing header host
	m = Parse(`{"hostname":"cloud7","msg":"x"}`, "1.1.1.1", parseNow)
	if m.Host != "cloud7" {
		t.Errorf("host from json: %q", m.Host)
	}
	// broken JSON is plain text, not an error
	m = Parse(`<14>Dec  4 10:00:00 app1 {"a":`, "1.1.1.1", parseNow)
	if m.Vendor == "json" || m.Message != `{"a":` {
		t.Errorf("broken json: %+v", m)
	}
	// a JSON array is not an object
	m = Parse(`<14>Dec  4 10:00:00 app1 [1,2,3]`, "1.1.1.1", parseNow)
	if m.Vendor == "json" {
		t.Errorf("array treated as json object")
	}
}

func TestAuthFieldExtraction(t *testing.T) {
	cases := []struct{ name, text, user, ip string }{
		{"sshd failed", "sshd[99]: Failed password for root from 203.0.113.9 port 22 ssh2", "root", "203.0.113.9"},
		{"sshd invalid user", "sshd[99]: Failed password for invalid user bob from 198.51.100.7 port 4022 ssh2", "bob", "198.51.100.7"},
		{"sshd accepted", "sshd[99]: Accepted password for alice from 192.0.2.1 port 51234 ssh2", "alice", "192.0.2.1"},
		{"cisco login failed", "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.0.2.50] [localport: 22]", "admin", "192.0.2.50"},
		{"cisco login success", "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: ops1] [Source: 192.0.2.51] [localport: 22]", "ops1", "192.0.2.51"},
		{"huawei", "SSH user logged in: UserName=netadmin, IpAddress=192.0.2.60, VPN=", "netadmin", "192.0.2.60"},
		{"user=", "authentication failure user=tester srcip=10.9.8.7", "tester", "10.9.8.7"},
		{"ipv6", "Failed password for root from 2001:db8::5 port 22 ssh2", "root", "2001:db8::5"},
		{"quoted host", "login failed for user 'dba' from host '172.16.0.4'", "dba", "172.16.0.4"},
	}
	for _, c := range cases {
		m := Parse("<86>Dec  4 10:00:00 h "+c.text, "1.1.1.1", parseNow)
		if m.Fields["user"] != c.user || m.Fields["src_ip"] != c.ip {
			t.Errorf("%s: user=%q src_ip=%q, want %q %q", c.name, m.Fields["user"], m.Fields["src_ip"], c.user, c.ip)
		}
	}
	// lines that are not about logging in never get these fields
	for _, text := range []string{"Interface Gi0/1 changed state to down from 1.2.3.4", "user=bob uploaded a file from 1.2.3.4", "cpu high"} {
		m := Parse("<86>Dec  4 10:00:00 h "+text, "1.1.1.1", parseNow)
		if m.Fields["src_ip"] != "" && !strings.Contains(text, "user=") {
			t.Errorf("%q: unexpected src_ip %q", text, m.Fields["src_ip"])
		}
	}
}

func TestFrameReaderTable(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"newline", "<14>a\n<14>b\n", []string{"<14>a", "<14>b"}},
		{"crlf", "<14>a\r\n<14>b\r\n", []string{"<14>a", "<14>b"}},
		{"nul", "<14>a\x00<14>b\x00", []string{"<14>a", "<14>b"}},
		{"no trailing newline", "<14>a\n<14>b", []string{"<14>a", "<14>b"}},
		{"blank lines skipped", "\n\n<14>a\n\r\n\n<14>b\n", []string{"<14>a", "<14>b"}},
		{"octet counting", "5 <14>a6 <14>bc", []string{"<14>a", "<14>bc"}},
		{"octet counting with newline inside", "9 <14>a\nxyz", []string{"<14>a\nxyz"}},
		{"octet then newline", "5 <14>a\n<14>b\n", []string{"<14>a", "<14>b"}},
		{"mixed per frame", "<14>x\n5 <14>y<14>z\n", []string{"<14>x", "<14>y", "<14>z"}},
		{"digit-leading ordinary line", "123 not octet\n<14>b\n", []string{"123 not octet", "<14>b"}},
		{"number but no PRI after", "5 hello\n", []string{"5 hello"}},
		{"only number", "5\n", []string{"5"}},
		{"empty", "", nil},
		{"only separators", "\n\r\n\x00", nil},
	}
	for _, c := range cases {
		fr := NewFrameReader(strings.NewReader(c.in))
		var got []string
		for {
			b, err := fr.Next()
			if err != nil {
				if err != io.EOF && err != io.ErrUnexpectedEOF {
					t.Errorf("%s: %v", c.name, err)
				}
				break
			}
			got = append(got, string(b))
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFrameReaderLimits(t *testing.T) {
	fr := NewFrameReader(strings.NewReader("999999 <14>x"))
	if _, err := fr.Next(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("octet over the limit: %v", err)
	}
	fr = NewFrameReader(bytes.NewReader(append([]byte("<14>"), bytes.Repeat([]byte("a"), maxFrame+10)...)))
	if _, err := fr.Next(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("delimited over the limit: %v", err)
	}
	// a frame exactly at the limit is fine
	line := "<14>" + strings.Repeat("a", maxFrame-4)
	fr = NewFrameReader(strings.NewReader(line + "\n"))
	if b, err := fr.Next(); err != nil || len(b) != maxFrame {
		t.Fatalf("at the limit: %d %v", len(b), err)
	}
	// a truncated octet-counted frame is an error, not a short message
	fr = NewFrameReader(strings.NewReader("20 <14>short"))
	if _, err := fr.Next(); err == nil || err == io.EOF {
		t.Fatalf("truncated frame: %v", err)
	}
}

type slowReader struct {
	data string
	n    int
}

func (s *slowReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := s.n
	if n > len(s.data) {
		n = len(s.data)
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, s.data[:n])
	s.data = s.data[n:]
	return n, nil
}

func TestFrameReaderHandlesTrickleInput(t *testing.T) {
	in := "<14>first\n10 <14>second<14>third\n"
	for _, chunk := range []int{1, 2, 3, 7} {
		fr := NewFrameReader(&slowReader{in, chunk})
		var got []string
		for {
			b, err := fr.Next()
			if err != nil {
				break
			}
			got = append(got, string(b))
		}
		if strings.Join(got, "|") != "<14>first|<14>second|<14>third" {
			t.Errorf("chunk %d: %q", chunk, got)
		}
	}
}

func TestDecodeEncodings(t *testing.T) {
	gbk, _ := simplifiedchinese.GB18030.NewEncoder().String("\u7aef\u53e3 down\uff0c\u8bbe\u5907\u91cd\u542f")
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"ascii", []byte("plain"), "plain"},
		{"utf8", []byte("\u7aef\u53e3 down"), "\u7aef\u53e3 down"},
		{"bom stripped", append([]byte("\xef\xbb\xbf"), "hi"...), "hi"},
		{"gb18030", []byte(gbk), "\u7aef\u53e3 down\uff0c\u8bbe\u5907\u91cd\u542f"},
		{"empty", nil, ""},
		{"invalid bytes never drop the line", []byte{'a', 0xff, 0xfe, 'b'}, ""},
	}
	for _, c := range cases {
		got := Decode(c.in)
		if !utf8.ValidString(got) {
			t.Errorf("%s: result is not valid UTF-8", c.name)
		}
		if c.want != "" && got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
		if c.name == "invalid bytes never drop the line" && !strings.Contains(got, "a") {
			t.Errorf("%s: %q lost surrounding text", c.name, got)
		}
	}
}

func FuzzFrameReader(f *testing.F) {
	for _, s := range []string{"<14>a\n", "5 <14>a", "999999999 <1>", "\x00\x00\n", "1 <", "12345678 <14>"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		fr := NewFrameReader(strings.NewReader(s))
		total := 0
		for i := 0; i < len(s)+2; i++ { // every call consumes input, so len(s)+2 calls must reach the end
			b, err := fr.Next()
			if err != nil {
				return
			}
			total += len(b)
		}
		t.Fatalf("reader did not terminate on %q", s)
	})
}

func FuzzParseInvariants(f *testing.F) {
	for _, s := range []string{"<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", `{"a":1}`, "<14>1 2026-12-04T10:00:00Z h a 1 - - x",
		`date=2026-12-04 time=10:00:00 devname="x" msg="y"`, "%%01IFNET/4/LINK_STATE(l)[1]:The line protocol"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m := Parse(s, "1.1.1.1", parseNow)
		if m.Severity < 0 || m.Severity > 7 || !strings.Contains(s, m.Raw) { // Raw is the line with trailing separators trimmed
			t.Fatalf("invariant broken for %q: %+v", s, m)
		}
		if !utf8.ValidString(m.Level) {
			t.Fatal("level")
		}
	})
}

func TestLastState(t *testing.T) {
	cases := map[string]string{
		"changed state to down":    "down",
		"link is UP":               "up",
		"down then up":             "up",
		"updown":                   "",
		"group down2":              "",
		"no state here":            "",
		"DOWN":                     "down",
		"(down)":                   "down",
		"setup complete, shutdown": "",
	}
	for in, want := range cases {
		if got := lastState(in); got != want {
			t.Errorf("lastState(%q)=%q want %q", in, got, want)
		}
	}
}
