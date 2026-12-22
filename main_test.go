package main

import (
	"os"
	"testing"
)

// The tests pass their own home folder; APPDATA would still point at the real one.
func TestMain(m *testing.M) {
	os.Unsetenv("APPDATA")
	os.Exit(m.Run())
}
