package main

import (
	"os"
	"testing"
)

// The tests pass their own home folder; these would still point at the real one.
func TestMain(m *testing.M) {
	for _, v := range []string{"APPDATA", "CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		os.Unsetenv(v)
	}
	listDistros = func() []wslDistro { return nil }
	os.Exit(m.Run())
}
