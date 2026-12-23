package auth

import (
	"os"
	"testing"
)

// 600,000 iterations would be computed many times in every test, so tests lower it to the minimum Import allows.
func TestMain(m *testing.M) {
	iterations = 100000
	os.Exit(m.Run())
}
