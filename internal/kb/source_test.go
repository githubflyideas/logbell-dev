package kb

import (
	"sort"
	"testing"
)

// Every covered vendor has a source, retrievable by vendor and source ID; a miss returns false and does not panic.
func TestSourceLookupAndVendors(t *testing.T) {
	k, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	vs := k.Vendors()
	if len(vs) == 0 || !sort.StringsAreSorted(vs) {
		t.Fatalf("vendor list should be non-empty and sorted: %v", vs)
	}
	withDocs := 0
	for _, v := range vs {
		if len(k.Sources[v]) == 0 {
			continue // for these vendors the source is the link on each record
		}
		withDocs++
		first := k.Sources[v][0]
		got, ok := k.Source(v, first.ID)
		if !ok || got != first {
			t.Errorf("cannot retrieve %s source %q: %+v %v", v, first.ID, got, ok)
		}
	}
	if withDocs == 0 {
		t.Error("at least H3C should carry a document source list")
	}
	if _, ok := k.Source("no such vendor", "x"); ok {
		t.Error("a nonexistent vendor should not return a source")
	}
	if _, ok := k.Source(vs[0], "no such number"); ok {
		t.Error("a nonexistent ID should not return a source")
	}
}

// Newly added BMC entries: each carries a source link and is findable by mnemonic.
func TestBMCEntriesAreSourced(t *testing.T) {
	k, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"TMP0120", "TMP0121", "PSU0003", "FQXSPPW0006I"}
	for _, mn := range want {
		ms := k.ByMnemonic(mn)
		if len(ms) == 0 {
			t.Errorf("%s is not covered", mn)
			continue
		}
		for _, m := range ms {
			if len(m.Source) < 8 || m.Source[:8] != "https://" {
				t.Errorf("%s has no source link: %+v", mn, m)
			}
		}
	}
	if got := k.ByMnemonic("tmp0120"); len(got) == 0 {
		t.Error("mnemonic lookup should be case-insensitive")
	}
	if got := k.ByMnemonic("no-such-mnemonic"); got != nil {
		t.Errorf("a miss should return empty: %v", got)
	}
}
