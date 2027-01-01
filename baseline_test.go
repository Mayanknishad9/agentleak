package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func otherToken() string { return "gh" + "p_" + strings.Repeat("C3d4", 9) }

// scanLogs runs a scan of dir. baseline is nil for a scan without the flag.
func scanLogs(dir string, asJSON bool, baseline *string, more ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = runScanTo(filepath.Dir(dir), append([]string{dir}, more...), false, asJSON, 0, false, baseline, &o, &e)
	return code, o.String(), e.String()
}

// savedBaseline scans a log with one secret and returns its folder, the JSON
// report and the path where the caller can save it.
func savedBaseline(t *testing.T) (logs, report, path string) {
	t.Helper()
	home := t.TempDir()
	logs = filepath.Join(home, "logs")
	writeLog(t, filepath.Join(logs, "old.log"), "TOKEN="+fakeToken()+"\n")
	code, report, errOut := scanLogs(logs, true, nil)
	if code != 1 || errOut != "" {
		t.Fatalf("first scan: exit %d, stderr %q", code, errOut)
	}
	return logs, report, filepath.Join(home, "report.json")
}

func TestBaselineShowsOnlyNewSecrets(t *testing.T) {
	logs, report, path := savedBaseline(t)
	writeLog(t, path, report)
	// The known secret is also in a new file: it is still the same secret.
	writeLog(t, filepath.Join(logs, "new.log"), "A="+fakeToken()+"\nB="+otherToken()+"\n")

	code, out, _ := scanLogs(logs, false, &path)
	if code != 1 {
		t.Errorf("exit = %d, want 1 for a new secret", code)
	}
	for _, want := range []string{"✗ 1 new secret(s) found", Mask(otherToken()), "1 secret(s) still on disk were left out"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, Mask(fakeToken())) {
		t.Errorf("report shows the known secret:\n%s", out)
	}

	code, out, errOut := scanLogs(logs, true, &path)
	var leaks []Leak
	if err := json.Unmarshal([]byte(out), &leaks); err != nil {
		t.Fatalf("stdout is not a JSON list: %v\n%s", err, out)
	}
	if code != 1 || len(leaks) != 1 || leaks[0].Fingerprint != fingerprint([]byte(otherToken())) {
		t.Errorf("--json: exit %d, got %+v, want only the new secret", code, leaks)
	}
	if !strings.Contains(errOut, "1 secret(s) still on disk were left out") {
		t.Errorf("--json: stderr should count the known secrets, got %q", errOut)
	}
}

func TestBaselineOnlyKnownSecrets(t *testing.T) {
	logs, report, path := savedBaseline(t)
	writeLog(t, path, report)

	code, out, _ := scanLogs(logs, false, &path)
	if code != 0 {
		t.Errorf("exit = %d, want 0 without a new secret", code)
	}
	if !strings.Contains(out, "✓ No new secrets found") || !strings.Contains(out, "1 secret(s) still on disk were left out") {
		t.Errorf("report should not read as \"no secrets\":\n%s", out)
	}
	if code, out, _ = scanLogs(logs, true, &path); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Errorf("--json: exit %d, stdout %q, want 0 and an empty list", code, out)
	}

	// An incomplete scan is still an error.
	code, out, _ = scanLogs(logs, false, &path, filepath.Join(logs, "missing"))
	if code != 2 || !strings.Contains(out, "The scan is incomplete: the files read hold no new secrets") {
		t.Errorf("unreadable path: exit %d, want 2:\n%s", code, out)
	}
}

func TestBaselineFromCleanScan(t *testing.T) {
	logs, _, path := savedBaseline(t)
	writeLog(t, path, "[]\n")
	if code, out, _ := scanLogs(logs, false, &path); code != 1 || !strings.Contains(out, "0 secret(s) still on disk were left out") {
		t.Errorf("exit = %d, want 1: every secret is new:\n%s", code, out)
	}
}

// Windows PowerShell 5.1 writes UTF-16 for ">" and adds a mark to UTF-8.
func TestBaselineEncodings(t *testing.T) {
	logs, report, path := savedBaseline(t)
	for name, saved := range map[string]string{
		"UTF-16":           toUTF16(binary.LittleEndian, mark+report),
		"UTF-8 and a mark": mark + report,
	} {
		writeLog(t, path, saved)
		if code, out, errOut := scanLogs(logs, false, &path); code != 0 {
			t.Errorf("%s: exit = %d, want 0\n%s%s", name, code, out, errOut)
		}
	}
}

func TestBrokenBaselineIsError(t *testing.T) {
	logs, report, path := savedBaseline(t)
	for name, saved := range map[string]string{
		"empty file":       "",
		"cut off":          report[:len(report)/2],
		"two reports":      report + report,
		"null":             "null",
		"not a list":       `{"leaks": []}`,
		"text report":      "✓ No secrets found in agent session logs.\n",
		"no fingerprint":   `[{"rule": "github-token"}]`,
		"null entry":       "[null]",
		"other tool":       `[{"Fingerprint": "3f2a:config.yml:github-pat:7"}]`,
		"last one damaged": strings.TrimSuffix(strings.TrimSpace(report), "]") + `, {"fingerprint": "12"}]`,
	} {
		writeLog(t, path, saved)
		for _, asJSON := range []bool{false, true} {
			code, out, errOut := scanLogs(logs, asJSON, &path)
			if code != 2 || out != "" || !strings.Contains(errOut, "report.json is not a complete") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2, no report and the file's name", name, code, out, errOut)
			}
		}
	}

	for _, missing := range []string{filepath.Join(logs, "no-such-report.json"), logs, ""} {
		if code, out, errOut := scanLogs(logs, false, &missing); code != 2 || out != "" || !strings.Contains(errOut, "can't use the baseline") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want 2 and no report", missing, code, out, errOut)
		}
	}
}
