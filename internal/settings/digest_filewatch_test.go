package settings

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDigestDefaultsNormalizeAndPersist(t *testing.T) {
	def := DefaultDigest()
	if !def.Enabled || def.WaitSec != 15 || def.IntervalSec != 60 {
		t.Fatalf("default digest = %+v", def)
	}
	if cloneDigest(nil) != nil {
		t.Fatal("cloneDigest(nil) should stay nil")
	}
	cp := cloneDigest(&def)
	cp.WaitSec = 99
	if def.WaitSec != 15 {
		t.Fatal("cloneDigest must not share storage with the original")
	}

	for _, bad := range []DigestConfig{
		{Enabled: true, WaitSec: -1, IntervalSec: 60},
		{Enabled: true, WaitSec: 301, IntervalSec: 60},
		{Enabled: false, WaitSec: 15, IntervalSec: 4},
		{Enabled: false, WaitSec: 15, IntervalSec: 3601},
	} {
		if _, err := NormalizeDigest(bad); err == nil {
			t.Errorf("NormalizeDigest(%+v) accepted an out-of-range value", bad)
		}
	}
	got, err := NormalizeDigest(DigestConfig{Enabled: true, WaitSec: 0, IntervalSec: 60})
	if err != nil || got.WaitSec != 15 {
		t.Fatalf("enabled digest with wait 0 should fall back to 15s, got %+v err=%v", got, err)
	}
	got, err = NormalizeDigest(DigestConfig{Enabled: false, WaitSec: 0, IntervalSec: 5})
	if err != nil || got.WaitSec != 0 || got.Enabled {
		t.Fatalf("disabled digest keeps wait 0, got %+v err=%v", got, err)
	}

	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetDigest(DigestConfig{Enabled: true, WaitSec: 400, IntervalSec: 60}); err == nil {
		t.Fatal("SetDigest accepted an invalid wait")
	}
	if err := s.SetDigest(DigestConfig{Enabled: false, WaitSec: 20, IntervalSec: 90}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	saved := s2.Get().Digest
	if saved == nil || saved.Enabled || saved.WaitSec != 20 || saved.IntervalSec != 90 {
		t.Fatalf("digest settings did not persist: %+v", saved)
	}
	g := s2.Get()
	if g.Digest == saved {
		t.Fatal("Get should return a copy of the digest settings")
	}
}

func TestFileWatchTrimsPathsAndPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetFileWatch(FileWatch{Enabled: true, Paths: []string{"  ", ""}}); err == nil {
		t.Fatal("enabled file watching without a path should be rejected")
	}
	if err := s.SetFileWatch(FileWatch{Enabled: true, Paths: []string{" /var/log/syslog ", "", "/var/log/messages"}}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	fw := s2.Get().FileWatch
	if fw == nil || !fw.Enabled || len(fw.Paths) != 2 || fw.Paths[0] != "/var/log/syslog" || fw.Paths[1] != "/var/log/messages" {
		t.Fatalf("file watch settings = %+v", fw)
	}
	if cloneFileWatch(nil) != nil {
		t.Fatal("cloneFileWatch(nil) should stay nil")
	}
	if err := s2.SetFileWatch(FileWatch{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if got := s2.Get().FileWatch; got == nil || got.Enabled {
		t.Fatalf("disabled file watch = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "settings.json")); err != nil {
		t.Fatal(err)
	}
}
