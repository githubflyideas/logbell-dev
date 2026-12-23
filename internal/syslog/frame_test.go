package syslog

import (
	"io"
	"strings"
	"testing"
)

func TestFrameReader(t *testing.T) {
	in := "<34>1 a\n" + // newline-separated
		"9 <34>1 b c" + "10 <34>1 dd e" + // length prefix, no trailing newline
		"<34>x\r\n" + // CRLF
		"<34>y\x00" + // NUL-separated
		"12345 is not a length prefix\n" + // starts with a digit but is not a length prefix
		"6 <34>z \n" + // length prefix plus newline (the only form the old code supported)
		"<34>last-without-newline"
	want := []string{"<34>1 a", "<34>1 b c", "<34>1 dd e", "<34>x", "<34>y", "12345 is not a length prefix", "<34>z ", "<34>last-without-newline"}
	f := NewFrameReader(strings.NewReader(in))
	var got []string
	for {
		b, err := f.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(b))
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("\ngot  %q\nwant %q", got, want)
	}
}
