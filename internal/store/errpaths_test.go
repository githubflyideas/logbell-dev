package store

import "testing"

// A failed bookkeeping write must not vanish: it is counted and turns Health
// red, which /readyz and /api/v1/health report.
func TestBookkeepingFailuresReachHealth(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }() // test cleanup
	if ok, _ := s.Health(); !ok {
		t.Fatal("fresh store should be healthy")
	}
	before := s.errCount.Load()

	s.execNote("test write", "INSERT INTO no_such_table VALUES (1)")
	if s.errCount.Load() != before+1 {
		t.Fatalf("errCount = %d, want %d", s.errCount.Load(), before+1)
	}
	if ok, _ := s.Health(); ok {
		t.Error("Health still ok after a failed write")
	}

	// No row is not a failure.
	var n int
	s.scanNote("test read", s.db.QueryRow("SELECT 1 WHERE 0"), &n)
	if s.errCount.Load() != before+1 {
		t.Error("sql.ErrNoRows was counted as a failure")
	}
	s.scanNote("test read", s.db.QueryRow("SELECT * FROM no_such_table"), &n)
	if s.errCount.Load() != before+2 {
		t.Error("a failed read was not counted")
	}
}
