package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScanMissingExtraPathIsError(t *testing.T) {
	home := t.TempDir()
	missing := filepath.Join(home, "no-such-folder")

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{missing}, false, false, 0, false, nil, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing --path, got %d (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "no-such-folder") {
		t.Fatalf("expected missing path on stderr, got %q", errOut.String())
	}
	if strings.Contains(out.String(), "✓ No secrets found") {
		t.Fatalf("report must not claim clean result when --path could not be read: %q", out.String())
	}
	if !strings.Contains(out.String(), "could not be read") {
		t.Fatalf("expected warning in report, got %q", out.String())
	}
}

func TestScanJSONStaysPlainListOnReadError(t *testing.T) {
	home := t.TempDir()
	missing := filepath.Join(home, "missing-dir")

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{missing}, false, true, 0, false, nil, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("stdout must stay valid JSON list of findings: %v (out=%q)", err, out.String())
	}
	if len(leaks) != 0 {
		t.Fatalf("expected empty JSON array, got %d items", len(leaks))
	}
	if !strings.Contains(errOut.String(), "missing-dir") {
		t.Fatalf("expected read error on stderr, got %q", errOut.String())
	}
}

func TestScanSecretsAndReadErrorReturnsExit1(t *testing.T) {
	home := t.TempDir()
	logFile := filepath.Join(home, "session.log")
	fakeToken := "gh" + "p_" + strings.Repeat("A1b2", 9)
	if err := os.WriteFile(logFile, []byte("token="+fakeToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(home, "does-not-exist")

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{logFile, missing}, false, false, 0, false, nil, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 when secrets are found alongside read error, got %d", code)
	}
	if !strings.Contains(errOut.String(), "does-not-exist") {
		t.Fatalf("expected missing path on stderr, got %q", errOut.String())
	}
	if !strings.Contains(out.String(), "secret(s) found") {
		t.Fatalf("expected findings in stdout, got %q", out.String())
	}
}

func TestScanWithErrorsIgnoresVanishedFileAndReportsUnreadableEntry(t *testing.T) {
	dir := t.TempDir()
	vanished := filepath.Join(dir, "vanished.log")

	// A file deleted between Discover and Scan is normal and not an error.
	_, scanned, _, errs := ScanWithErrors([]File{{Agent: "custom", Path: vanished, Size: 10}})
	if scanned != 0 || len(errs) != 0 {
		t.Fatalf("vanished file should not be an error: scanned=%d errs=%v", scanned, errs)
	}

	// Passing a directory as a File fails to read on Linux, macOS, and Windows.
	subDir := filepath.Join(dir, "not-a-file")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, scanned, _, errs = ScanWithErrors([]File{{Agent: "custom", Path: subDir, Size: 10}})
	if scanned != 0 || len(errs) != 1 || errs[0].Path != subDir {
		t.Fatalf("expected 1 read error for directory entry, got scanned=%d errs=%v", scanned, errs)
	}
}

func TestScanUnreadableFilePermissionUnix(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 000 does not block reads on Windows or as root")
	}
	home := t.TempDir()
	secretLog := filepath.Join(home, "locked.log")
	if err := os.WriteFile(secretLog, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretLog, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(secretLog, 0o600) })

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{secretLog}, false, false, 0, false, nil, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 for unreadable file, got %d (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "locked.log") {
		t.Fatalf("expected locked.log on stderr, got %q", errOut.String())
	}
}

func TestFixWarnsAndExits2OnReadError(t *testing.T) {
	home := t.TempDir()
	missing := filepath.Join(home, "missing.log")

	var out, errOut bytes.Buffer
	code := runFixTo(home, []string{missing}, false, true, false, false, strings.NewReader(""), &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 from fix on unreadable --path, got %d", code)
	}
	if !strings.Contains(errOut.String(), "missing.log") {
		t.Fatalf("expected missing.log on stderr, got %q", errOut.String())
	}
	if !strings.Contains(out.String(), "could not be read") {
		t.Fatalf("expected warning from fix, got %q", out.String())
	}
}

func TestMissingAdapterFoldersAreNotErrors(t *testing.T) {
	home := t.TempDir()
	var out, errOut bytes.Buffer
	code := runScanTo(home, nil, false, false, 0, false, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0 with empty home, got %d (err=%q)", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected empty stderr for missing adapters, got %q", errOut.String())
	}
}

func TestDashboardReportsUnreadCount(t *testing.T) {
	home := t.TempDir()
	missing := filepath.Join(home, "no-such-path")
	s := newServer(home, []string{missing}, "127.0.0.1:0")
	res := s.scan()
	if res.Unread != 1 {
		t.Fatalf("expected Unread=1 in dashboard scanResult, got %d", res.Unread)
	}
}
