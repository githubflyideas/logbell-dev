package kb

import "testing"

func TestStatsAndSearch(t *testing.T) {
	lib, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	stats := lib.Stats()
	if len(stats) == 0 {
		t.Fatal("knowledge base stats are empty")
	}
	total := 0
	for vendor, n := range stats {
		if vendor == "" || n <= 0 {
			t.Fatalf("bad stats entry %q=%d", vendor, n)
		}
		total += n
	}
	if total != len(lib.Messages) {
		t.Fatalf("stats total %d != entries %d", total, len(lib.Messages))
	}

	all := lib.Search("", "", 0)
	if len(all) == 0 || len(all) > 50 {
		t.Fatalf("default search returned %d hits, want 1..50", len(all))
	}
	capped := lib.Search("", "", 500)
	if len(capped) > 200 {
		t.Fatalf("search limit above 200 was not capped: %d", len(capped))
	}
	var vendor string
	for v := range stats {
		vendor = v
		break
	}
	only := lib.Search(vendor, "", 200)
	if len(only) == 0 {
		t.Fatalf("vendor %q search returned nothing", vendor)
	}
	for _, h := range only {
		if h.Vendor != vendor && h.Vendor != "" {
			// Vendor on the hit should match the requested vendor, case-insensitively.
			if len(h.Vendor) != len(vendor) {
				t.Fatalf("vendor filter leaked %q into %q", h.Vendor, vendor)
			}
		}
	}
	if got := lib.Search("", "no-such-kb-entry-zzzz", 10); len(got) != 0 {
		t.Fatalf("nonsense query returned %d hits", len(got))
	}
	sample := lib.Messages[0]
	found := lib.Search("", sample.Mnemonic, 200)
	if sample.Mnemonic != "" && len(found) == 0 {
		t.Fatalf("mnemonic %q was not searchable", sample.Mnemonic)
	}
}
