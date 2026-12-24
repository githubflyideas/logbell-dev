package settings

import "testing"

// TestWebTLSPersist: an old data directory without web_tls yields nil (following the command-line self-signed default);
// after saving and reopening it is still there; invalid values never enter the system.
func TestWebTLSPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().WebTLS != nil {
		t.Fatalf("a new directory should not have web_tls: %+v", s.Get().WebTLS)
	}
	if err := s.SetWebTLS(WebTLS{Mode: "acme", Domain: "Logbell.Example.com", Email: "a@example.com", Redirect: true}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := s2.Get().WebTLS
	if w == nil || w.Mode != "acme" || w.Domain != "logbell.example.com" || !w.Redirect {
		t.Fatalf("web_tls should persist after reopening: %+v", w)
	}
	for _, bad := range []WebTLS{{Mode: "bogus"}, {Mode: "acme", Domain: "127.0.0.1", Email: "a@example.com"}, {Mode: "acme", Domain: "ok.example.com", Email: "x"}} {
		if err := s.SetWebTLS(bad); err == nil {
			t.Fatalf("invalid settings should be rejected: %+v", bad)
		}
	}
	if s.Get().WebTLS.Mode != "acme" {
		t.Fatal("original settings must not change after rejection")
	}
}

// TestValidateACMEDomain is the domain validation table: public domains pass; IPs/local names/malformed names are rejected with a self-signed suggestion.
func TestValidateACMEDomain(t *testing.T) {
	good := []string{
		"example.com",
		"logbell.example.com",
		"a.b.c.example.co.jp",
		"my-host123.example.org",
		"123.example.com",
	}
	for _, d := range good {
		if err := ValidateACMEDomain(d); err != nil {
			t.Errorf("%q should be allowed: %v", d, err)
		}
	}
	bad := []struct {
		domain string
		want   string
	}{
		{"", "domain"},
		{"127.0.0.1", "self-signed"},
		{"192.168.0.1", "self-signed"},
		{"::1", "self-signed"},
		{"localhost", "self-signed"},
		{"nas.local", "self-signed"},
		{"host.localhost", "self-signed"},
		{"nodot", "malformed"},
		{".example.com", "malformed"},
		{"example.com.", "malformed"},
		{"exa..mple.com", "malformed"},
		{"-bad.example.com", "malformed"},
		{"bad-.example.com", "malformed"},
		{"bad_name.example.com", "illegal characters"},
		{"*.example.com", "malformed"},
		{"exam ple.com", "malformed"},
		{"example.com:8080", "malformed"},
		{"https://example.com", "malformed"},
	}
	for _, tc := range bad {
		err := ValidateACMEDomain(tc.domain)
		if err == nil {
			t.Errorf("%q should be rejected", tc.domain)
			continue
		}
		if !contains(err.Error(), tc.want) {
			t.Errorf("%q rejection message should contain %q: %v", tc.domain, tc.want, err)
		}
	}
}

// TestNormalizeWebTLS covers mode and email normalization.
func TestNormalizeWebTLS(t *testing.T) {
	v, err := NormalizeWebTLS(WebTLS{Mode: " ACME ", Domain: "LB.Example.COM", Email: " a@example.com ", Redirect: true})
	if err != nil {
		t.Fatal(err)
	}
	if v.Mode != "acme" || v.Domain != "lb.example.com" || v.Email != "a@example.com" {
		t.Fatalf("normalization mismatch: %+v", v)
	}
	for _, mode := range []string{"off", "self", "upload"} {
		if _, err := NormalizeWebTLS(WebTLS{Mode: mode}); err != nil {
			t.Errorf("mode %s should be allowed: %v", mode, err)
		}
	}
	for _, bad := range []WebTLS{
		{Mode: ""},
		{Mode: "https"},
		{Mode: "acme", Domain: "ok.example.com", Email: "a@b"},
		{Mode: "acme", Domain: "ok.example.com", Email: "a b@example.com"},
		{Mode: "acme", Domain: "ok.example.com", Email: "@example.com"},
	} {
		if _, err := NormalizeWebTLS(bad); err == nil {
			t.Errorf("should be rejected: %+v", bad)
		}
	}
}
