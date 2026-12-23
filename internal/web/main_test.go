package web

import (
	"os"
	"testing"

	"github.com/githubflyideas/logbell/internal/auth"
)

// Every test creates an account and logs in; 600,000 iterations would drag the tests out to minutes.
func TestMain(m *testing.M) {
	auth.SetWorkFactorForTests(100_000)
	os.Exit(m.Run())
}
