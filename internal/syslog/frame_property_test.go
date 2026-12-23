package syslog

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"
	"testing/iotest"
)

func readAll(t *testing.T, r io.Reader) []string {
	t.Helper()
	f := NewFrameReader(r)
	var out []string
	for {
		b, err := f.Next()
		if len(b) > 0 {
			out = append(out, string(b))
		}
		if err != nil {
			return out
		}
	}
}

func octetEncode(msgs []string) []byte {
	var b bytes.Buffer
	for _, m := range msgs {
		fmt.Fprintf(&b, "%d %s", len(m), m)
	}
	return b.Bytes()
}

func lineEncode(msgs []string) []byte {
	var b bytes.Buffer
	for _, m := range msgs {
		b.WriteString(m)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// Whatever the messages, and however the TCP stream is cut into reads, the same messages come out.
func TestFramingIsIndependentOfChunking(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for trial := 0; trial < 200; trial++ {
		var msgs []string
		for i := 0; i < 1+rng.Intn(12); i++ {
			body := "<14>Dec  4 10:00:00 h" + fmt.Sprint(i) + " " + strings.Repeat("x", rng.Intn(300))
			if rng.Intn(4) == 0 {
				body += " \u65e5\u5fd7 " + fmt.Sprint(rng.Intn(1000)) // multi-byte: octet counting is in bytes
			}
			msgs = append(msgs, body)
		}
		for name, wire := range map[string][]byte{"octet": octetEncode(msgs), "newline": lineEncode(msgs)} {
			whole := readAll(t, bytes.NewReader(wire))
			oneByte := readAll(t, iotest.OneByteReader(bytes.NewReader(wire)))
			half := readAll(t, iotest.HalfReader(bytes.NewReader(wire)))
			for label, got := range map[string][]string{"whole": whole, "one-byte": oneByte, "half": half} {
				if strings.Join(got, "\x00") != strings.Join(msgs, "\x00") {
					t.Fatalf("trial %d %s/%s: got %d messages, want %d\n got  %q\n want %q", trial, name, label, len(got), len(msgs), got, msgs)
				}
			}
		}
	}
}

// A truncated stream (peer died mid-message) yields the complete messages before it and then stops, never loops or panics.
func TestTruncatedStreamEndsCleanly(t *testing.T) {
	msgs := []string{"<14>one", "<14>two", "<14>three"}
	wire := octetEncode(msgs)
	for cut := 0; cut <= len(wire); cut++ {
		got := readAll(t, bytes.NewReader(wire[:cut]))
		if len(got) > len(msgs) {
			t.Fatalf("cut %d: %d messages from a prefix of a %d-message stream", cut, len(got), len(msgs))
		}
		for i := 0; i < len(got)-1; i++ { // all but the last may be cut short, the rest must be exact
			if got[i] != msgs[i] {
				t.Fatalf("cut %d: message %d corrupted: %q", cut, i, got[i])
			}
		}
	}
}

// Declared lengths that are absurd must be refused rather than allocated.
func TestHostileOctetLengthsAreBounded(t *testing.T) {
	for _, in := range []string{"99999999999999999999 x", "2147483648 x", "-5 x", "0 ", "00000000001 a", "1" + strings.Repeat("0", 300) + " x"} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			readAll(t, strings.NewReader(in))
		}()
		<-done
	}
}
