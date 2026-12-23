package syslog

import (
	"bytes"
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzParse: no input (from any device on the network) may crash it, and output fields are valid UTF-8 with severity in 0-7.
func FuzzParse(f *testing.F) {
	for _, s := range append(fixtureLines, probe...) {
		f.Add([]byte(s))
	}
	f.Add([]byte("<999>\xff\xfe{\"a\":"))
	f.Add([]byte("1 2026-12-04T10:00:00Z h a p m [x a=\"\\]\"] body"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := Parse(Decode(b), "1.2.3.4", time.Now())
		if m.Severity < 0 || m.Severity > 7 || m.Level != Severity[m.Severity] {
			t.Fatalf("severity out of range: %d %q", m.Severity, m.Level)
		}
		if !utf8.ValidString(m.Message) || !utf8.ValidString(m.Host) {
			t.Fatalf("output is not valid UTF-8: %q", m.Message)
		}
	})
}

// FuzzFrame: no arbitrary TCP byte stream may crash it or loop forever.
func FuzzFrame(f *testing.F) {
	f.Add([]byte("12 <13>hello abc\n<13>x\n"))
	f.Add([]byte("99999999999 <1>"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := NewFrameReader(bytes.NewReader(b))
		for i := 0; i < len(b)+2; i++ {
			fr, err := r.Next()
			if err != nil {
				return
			}
			if len(fr) > maxFrame {
				t.Fatalf("frame exceeds cap: %d", len(fr))
			}
		}
		t.Fatal("read count exceeds input length, possible infinite loop")
	})
}
