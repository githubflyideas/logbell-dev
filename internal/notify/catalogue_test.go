package notify

import "testing"

// The add-channel dialog renders straight from Types(): a type with no
// fields, a field with no label, or a group the page does not know would
// show up as an empty or broken form. These tests pin the catalogue shape
// the page depends on, for all 62 types including the legacy six.

func TestCatalogueHas62Types(t *testing.T) {
	types := Types()
	if len(types) != 62 {
		t.Fatalf("catalogue has %d types, want 62", len(types))
	}
	seen := map[string]bool{}
	for _, ti := range types {
		if ti.ID == "" {
			t.Fatal("channel type with empty ID")
		}
		if seen[ti.ID] {
			t.Fatalf("duplicate channel type %q", ti.ID)
		}
		seen[ti.ID] = true
		if ti.Name == "" {
			t.Errorf("%s: empty display name", ti.ID)
		}
	}
}

func TestCatalogueGroupsAreKnown(t *testing.T) {
	known := map[string]bool{}
	for _, g := range Groups() {
		if g[0] == "" || g[1] == "" {
			t.Fatalf("group with empty id or name: %q", g)
		}
		if known[g[0]] {
			t.Fatalf("duplicate group %q", g[0])
		}
		known[g[0]] = true
	}
	if len(known) != 9 {
		t.Fatalf("catalogue has %d groups, want 9", len(known))
	}
	for _, ti := range Types() {
		if !known[ti.Group] {
			t.Errorf("%s: unknown group %q", ti.ID, ti.Group)
		}
	}
}

func TestEveryTypeHasUsableFields(t *testing.T) {
	for _, ti := range Types() {
		if len(ti.Fields) == 0 {
			t.Errorf("%s: no field definitions, add form would be empty", ti.ID)
			continue
		}
		keys := map[string]bool{}
		required := 0
		for _, f := range ti.Fields {
			if f.Key == "" {
				t.Errorf("%s: field with empty key", ti.ID)
			}
			if keys[f.Key] {
				t.Errorf("%s: duplicate field key %q", ti.ID, f.Key)
			}
			keys[f.Key] = true
			if f.Label == "" {
				t.Errorf("%s.%s: empty label", ti.ID, f.Key)
			}
			if f.Required {
				required++
			}
			if len(f.Options) > 0 && f.Default != "" {
				found := false
				for _, o := range f.Options {
					if o == f.Default {
						found = true
					}
				}
				if !found {
					t.Errorf("%s.%s: default %q not among options %v", ti.ID, f.Key, f.Default, f.Options)
				}
			}
		}
		if required == 0 {
			t.Errorf("%s: no required field, empty config would save", ti.ID)
		}
	}
}

func TestMainstreamChannelsPresent(t *testing.T) {
	byID := map[string]TypeInfo{}
	for _, ti := range Types() {
		byID[ti.ID] = ti
	}
	for _, id := range []string{
		"webex", "zulip", "chatwork", "kakaowork", "onebot",
		"whatsapp", "datadog", "apprise", "ifttt", "n8n",
	} {
		ti, ok := byID[id]
		if !ok {
			t.Errorf("mainstream channel %q missing from catalogue", id)
			continue
		}
		secret := false
		for _, f := range ti.Fields {
			if f.Secret {
				secret = true
			}
		}
		if !secret {
			t.Errorf("%s: no secret field marked, credential would echo on the page", id)
		}
	}
}

func TestLegacyChannelsCarryFieldDefinitions(t *testing.T) {
	legacy := 0
	for _, ti := range Types() {
		if !ti.Legacy {
			continue
		}
		legacy++
		if len(ti.Fields) == 0 {
			t.Errorf("legacy %s: fixed form crept back, want field definitions", ti.ID)
		}
	}
	if legacy != 6 {
		t.Fatalf("catalogue has %d legacy types, want 6", legacy)
	}
}
