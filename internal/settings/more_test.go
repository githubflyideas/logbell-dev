package settings

import (
	"testing"
)

func TestNormalizeSyslogAddr(t *testing.T) {
	for in, want := range map[string]string{"": "", " ": "", "514": ":514", ":514": ":514", "0.0.0.0:5514": "0.0.0.0:5514", "127.0.0.1:1": "127.0.0.1:1",
		"[::1]:514": "[::1]:514", "65535": ":65535"} {
		if got, err := NormalizeSyslogAddr(in); err != nil || got != want {
			t.Errorf("%q => %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"0", "65536", "-1", "abc", ":abc", "host:514", "1.2.3.4", "1.2.3.4:", ":0", "::1:514", "300.1.1.1:514"} {
		if _, err := NormalizeSyslogAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSettersPersistAndRollBack(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyslogAddr("5514"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyslogAddr("nope"); err == nil {
		t.Fatal("bad addr")
	}
	if g := s.Get(); g.SyslogAddr != ":5514" {
		t.Fatalf("a rejected value must leave the old one: %+v", g)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if g := s2.Get(); g.SyslogAddr != ":5514" {
		t.Fatalf("not persisted: %+v", g)
	}
	// clearing works
	if err := s2.SetSyslogAddr(""); err != nil || s2.Get().SyslogAddr != "" {
		t.Fatal("clear syslog addr")
	}
}

func TestGetReturnsACopy(t *testing.T) {
	s, _ := Open(t.TempDir())
	a := s.Get()
	a.Notify = append(a.Notify, a.Notify...)
	a.SyslogAddr = "tampered"
	if b := s.Get(); b.SyslogAddr == "tampered" {
		t.Fatal("Get must return a copy")
	}
}
