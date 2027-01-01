package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSince(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"24h":     24 * time.Hour,
		"7d":      7 * 24 * time.Hour,
		"90m":     90 * time.Minute,
		"106751d": 106751 * 24 * time.Hour,
	} {
		got, err := parseSince(in)
		if err != nil || got != want {
			t.Errorf("parseSince(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "nope", "-1h", "-7d", "0", "0s", "1.5d", "d", "213504d", "106752d", "2562048h"} {
		if got, err := parseSince(in); err == nil {
			t.Errorf("parseSince(%q) = %v, want error", in, got)
		}
	}
}

func TestScanSinceWALDatabase(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Cursor")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := chatDB(t, dir, nil, map[string]string{
		"bubbleId:a:b": `{"text":"` + fakeToken() + `"}`,
	})
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatal("WAL file was not created:", err)
	}
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(path, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runScanTo(home, []string{path}, false, true, 7*24*time.Hour, false, nil, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; out: %s err: %s", code, out.String(), errOut.String())
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("stdout must stay a JSON list: %v (out=%q)", err, out.String())
	}
	if len(leaks) != 1 {
		t.Errorf("leaks = %+v, want the secret in the WAL file", leaks)
	}
}

func TestScanSinceOldAndNew(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "projects")
	old := writeLog(t, filepath.Join(dir, "old.jsonl"), "TOKEN="+fakeToken()+"\n")
	writeLog(t, filepath.Join(dir, "new.jsonl"), "TOKEN=gh"+"p_"+strings.Repeat("C3d4", 9)+"\n")
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runScanTo(home, nil, false, false, 7*24*time.Hour, false, nil, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; out: %s err: %s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), "old.jsonl") || !strings.Contains(out.String(), "new.jsonl") {
		t.Errorf("report should name only the new file:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "older logs were not checked") {
		t.Errorf("report should say older logs were not checked:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Scanned 1 files") {
		t.Errorf("report should count only the new file:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = runScanTo(home, nil, false, true, 24*time.Hour, false, nil, &out, &errOut)
	if code != 1 {
		t.Fatalf("json exit = %d, want 1; err: %s", code, errOut.String())
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("stdout must stay a JSON list: %v (out=%q)", err, out.String())
	}
	if len(leaks) != 1 || len(leaks[0].Files) != 1 || !strings.Contains(leaks[0].Files[0], "new.jsonl") {
		t.Errorf("json leaks = %+v, want only new.jsonl", leaks)
	}
	if !strings.Contains(errOut.String(), "older logs were not checked") || !strings.Contains(errOut.String(), "24h") {
		t.Errorf("json stderr should note the skipped logs: %q", errOut.String())
	}
}

func TestScanSinceNoSecretsInOldLogs(t *testing.T) {
	home := t.TempDir()
	old := writeLog(t, filepath.Join(home, ".claude", "projects", "old.jsonl"), "TOKEN="+fakeToken()+"\n")
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runScanTo(home, nil, false, false, 7*24*time.Hour, false, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; out: %s err: %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "No secrets found") || !strings.Contains(out.String(), "older logs were not checked") {
		t.Errorf("report must not read as a clean full scan:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = runScanTo(home, nil, false, true, 7*24*time.Hour, false, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("json exit = %d, want 0", code)
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil || len(leaks) != 0 {
		t.Errorf("json output = %q, err %v; want empty list", out.String(), err)
	}
	if !strings.Contains(errOut.String(), "older logs were not checked") {
		t.Errorf("json stderr should note the skipped logs: %q", errOut.String())
	}
}

func TestScanSinceDays(t *testing.T) {
	home := t.TempDir()
	mid := writeLog(t, filepath.Join(home, ".claude", "projects", "mid.jsonl"), "TOKEN="+fakeToken()+"\n")
	midTime := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(mid, midTime, midTime); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := runScanTo(home, nil, false, false, 24*time.Hour, false, nil, &out, &errOut); code != 0 {
		t.Fatalf("24h exit = %d, want 0; out: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "No secrets found") {
		t.Errorf("24h report:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runScanTo(home, nil, false, false, 7*24*time.Hour, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("7d exit = %d, want 1; out: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "mid.jsonl") {
		t.Errorf("7d report should include the 2-day-old file:\n%s", out.String())
	}
}
