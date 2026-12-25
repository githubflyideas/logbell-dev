package syslog

import "testing"

func TestJSONNumbersKeepTheirValue(t *testing.T) {
	for in, want := range map[float64]string{0.0000001: "0.0000001", 12: "12", 1.25: "1.25", 1700000000123: "1700000000123", -0.5: "-0.5", 100: "100"} {
		var m Message
		flatten("n", in, &m)
		if got := m.Fields["n"]; got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}
