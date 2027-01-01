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

func TestScanReportFiles(t *testing.T) {
	home := t.TempDir()
	var files []string
	for _, name := range []string{"first.log", "second.log", "third.log"} {
		files = append(files, writeLog(t, filepath.Join(home, name), "TOKEN="+fakeToken()+"\n"))
	}

	const hint = "... and 2 more (--all-files lists them)"
	for _, tc := range []struct {
		name     string
		files    []string
		allFiles bool
		want     []string
		hidden   []string
	}{
		{"one file", files[:1], false, []string{"~/first.log"}, []string{"--all-files"}},
		{"several files", files, false, []string{"~/first.log", hint}, []string{"~/second.log", "~/third.log"}},
		{"all files", files, true, []string{"~/first.log", "~/second.log", "~/third.log"}, []string{"--all-files"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := runScanTo(home, tc.files, false, false, 0, tc.allFiles, nil, &out, &errOut); code != 1 {
				t.Fatalf("scan exit = %d, want 1 (err=%q)", code, errOut.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("report missing %q:\n%s", want, out.String())
				}
			}
			for _, hidden := range tc.hidden {
				if strings.Contains(out.String(), hidden) {
					t.Errorf("report unexpectedly shows %q:\n%s", hidden, out.String())
				}
			}
		})
	}

	var jsonDefault, jsonAll, errOut bytes.Buffer
	runScanTo(home, files, false, true, 0, false, nil, &jsonDefault, &errOut)
	runScanTo(home, files, false, true, 0, true, nil, &jsonAll, &errOut)
	if jsonDefault.String() != jsonAll.String() || !strings.Contains(jsonAll.String(), "~/third.log") {
		t.Errorf("--all-files should leave JSON output unchanged with all paths present:\n%s\n%s", &jsonDefault, &jsonAll)
	}
}

func TestReportSeverityColumn(t *testing.T) {
	leak := func(severity, name string) *Leak {
		return &Leak{Severity: severity, Name: name, Masked: "abc…xyz", Agents: []string{"Codex"}, Files: []string{"a.log", "b.log"}, Count: 2}
	}
	out := reportText(t.TempDir(), &Report{Leaks: []*Leak{leak("critical", "Private key"), leak("medium", "API key")}})
	pad := strings.Repeat(" ", 41)
	for _, want := range []string{
		"\n  critical  Private key                  abc…xyz                2× in 2 file(s)  Codex  last 0001-01-01\n",
		"\n  medium    API key                      abc…xyz                2× in 2 file(s)  Codex  last 0001-01-01\n",
		"\n" + pad + "a.log\n" + pad + "... and 1 more",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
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
			code := runFixTo(home, []string{p}, false, false, true, false, strings.NewReader(tc.answer), &out, &errOut)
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
	code := runFixTo(home, []string{p}, false, false, true, false, strings.NewReader("y\n"), &out, &errOut)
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
