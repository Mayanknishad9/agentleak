package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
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

func TestFixDeclinedExitsOne(t *testing.T) {
	for _, tc := range []struct{ name, answer, want string }{
		{"no", "n\n", "Nothing changed."},
		{"blank", "\n", "--yes"},
		{"eof", "", "--yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			p := writeLog(t, filepath.Join(home, "log.txt"), "TOKEN="+fakeToken()+"\n")
			var out, errOut bytes.Buffer
			code := runFixTo(home, []string{p}, false, false, true, strings.NewReader(tc.answer), &out, &errOut)
			if code != 1 {
				t.Errorf("fix exit = %d, want 1; output: %s", code, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("output %q does not contain %q", out.String(), tc.want)
			}
			if got, _ := os.ReadFile(p); !strings.Contains(string(got), fakeToken()) {
				t.Errorf("file changed after declining: %q", got)
			}
		})
	}
}

func TestFixAcceptedExitsZeroAndRedacts(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log.txt"), "TOKEN="+fakeToken()+"\n")
	var out, errOut bytes.Buffer
	code := runFixTo(home, []string{p}, false, false, true, strings.NewReader("y\n"), &out, &errOut)
	if code != 0 {
		t.Errorf("fix exit = %d, want 0; output: %s", code, out.String())
	}
	if got, _ := os.ReadFile(p); strings.Contains(string(got), fakeToken()) {
		t.Errorf("token still present after accepting: %q", got)
	}
}

func TestResolveVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current string
		info    *debug.BuildInfo
		want    string
	}{
		{"release ldflags win", "v1.2.3", nil, "v1.2.3"},
		{"dev falls back to module version", "dev", &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, "v1.2.3"},
		{"dev keeps dev when devel", "dev", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev"},
		{"dev keeps dev without module version", "dev", &debug.BuildInfo{}, "dev"},
		{"dev keeps dev without build info", "dev", nil, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.current, tc.info); got != tc.want {
				t.Errorf("resolveVersion(%q, %v) = %q, want %q", tc.current, tc.info, got, tc.want)
			}
		})
	}
}
