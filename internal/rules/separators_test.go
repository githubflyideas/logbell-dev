package rules

import (
	"slices"
	"strings"
	"testing"
)

// People typing with a Chinese or Japanese input method separate list values with full-width punctuation.
// Those separators are input syntax, not language: dropping them turns a list into one value that never matches.
func TestFullWidthSeparatorsSplitLists(t *testing.T) {
	c := Cond{Field: "state", Op: "in", Value: "down\uff0cup"}
	if err := c.compile(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.vals, []string{"down", "up"}) {
		t.Errorf("condition values = %q", c.vals)
	}
	if got := condVals(&Cond{Value: "down\uff0cup"}); !slices.Equal(got, []string{"down", "up"}) {
		t.Errorf("checked values = %q", got)
	}
}

func TestRuleCheckNamesTheDuplicatedList(t *testing.T) {
	w := Warnings([]Rule{{Name: "r", Events: []string{"port_down", "port_down"}, Hosts: []string{"a", "a"}}})
	got := strings.Join(w, "\n")
	for _, want := range []string{"event list contains", "device list contains"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}
