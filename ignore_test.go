package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIgnoreStoreValidationAndNoSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agentleak", "ignore.json")
	fp := fingerprint([]byte(fakeGitHub))

	if err := addIgnored(path, fakeGitHub, "should fail", time.Now()); err == nil {
		t.Fatal("expected raw secret to be rejected")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("ignore file should not be created for invalid fingerprint")
	}

	if err := addIgnored(path, fp, "revoked test key", time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("addIgnored: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), fakeGitHub) || strings.Contains(string(b), Mask(fakeGitHub)) {
		t.Fatalf("ignore file leaked secret or masked value: %s", b)
	}
	if !strings.Contains(string(b), fp) {
		t.Fatalf("ignore file missing fingerprint %s: %s", fp, b)
	}

	entries, err := loadIgnored(path)
	if err != nil || len(entries) != 1 || entries[0].Reason != "revoked test key" {
		t.Fatalf("loadIgnored = %+v, %v", entries, err)
	}
	removed, err := removeIgnored(path, fp)
	if err != nil || !removed {
		t.Fatalf("removeIgnored = %v, %v; want true, nil", removed, err)
	}
	entries, err = loadIgnored(path)
	if err != nil || len(entries) != 0 {
		t.Fatalf("after remove loadIgnored = %+v, %v", entries, err)
	}
}

func TestScanAndFixRespectIgnoredFindings(t *testing.T) {
	home := t.TempDir()
	ign := filepath.Join(t.TempDir(), "ignore.json")
	log := writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"),
		"OLD="+fakeGitHub+"\nNEW="+fakeStripe+"\n")
	oldFP := fingerprint([]byte(fakeGitHub))
	if err := addIgnored(ign, oldFP, "revoked", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	entries, _ := loadIgnored(ign)
	leaks, hidden, _, _ := ScanFiltered(Discover(home, nil), ignoredSet(entries))
	if hidden != 1 || len(leaks) != 1 || leaks[0].RuleID != "stripe-key" {
		t.Fatalf("ScanFiltered = %d leaks, %d hidden; want 1 stripe leak and 1 hidden", len(leaks), hidden)
	}

	if code := runFixWithIgnore(home, nil, true, true, ign); code != 0 {
		t.Fatalf("runFixWithIgnore exit = %d, want 0", code)
	}
	got, _ := os.ReadFile(log)
	if !strings.Contains(string(got), fakeGitHub) {
		t.Errorf("ignored secret was redacted: %q", got)
	}
	if strings.Contains(string(got), fakeStripe) || !strings.Contains(string(got), "[REDACTED:stripe-key]") {
		t.Errorf("new secret was not redacted: %q", got)
	}

	// Only the ignored secret remains, so scan exits 0 and reports 1 hidden.
	if code := runScanWithIgnore(home, nil, false, ign); code != 0 {
		t.Errorf("runScanWithIgnore exit = %d, want 0 when only ignored secrets remain", code)
	}
}

func TestFixSameLineIgnoredAndNewSecret(t *testing.T) {
	p := writeLog(t, filepath.Join(t.TempDir(), "s.jsonl"), "old="+fakeGitHub+" new="+fakeStripe+"\n")
	ignored := map[string]bool{fingerprint([]byte(fakeGitHub)): true}

	n, err := RedactFileExcept(p, ignored)
	if err != nil || n != 1 {
		t.Fatalf("RedactFileExcept = %d, %v; want 1, nil", n, err)
	}
	got, _ := os.ReadFile(p)
	want := "old=" + fakeGitHub + " new=[REDACTED:stripe-key]\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestServeIgnoreAndUnignore(t *testing.T) {
	home := t.TempDir()
	log := writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"),
		"OLD="+fakeGitHub+"\nNEW="+fakeStripe+"\n")
	s := newServer(home, nil, "127.0.0.1:7777")
	s.ignoreFile = filepath.Join(t.TempDir(), "ignore.json")
	h := s.routes()

	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:7777"
		r.Header.Set("X-Agentleak-Token", s.token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	oldFP := fingerprint([]byte(fakeGitHub))
	newFP := fingerprint([]byte(fakeStripe))

	w := do("POST", "/api/ignore", `{"fingerprint":"`+oldFP+`","reason":"revoked"}`)
	if w.Code != 200 {
		t.Fatalf("ignore status %d: %s", w.Code, w.Body)
	}
	var res scanResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Ignored != 1 || len(res.Leaks) != 1 || res.Leaks[0].Fingerprint != newFP {
		t.Fatalf("after ignore: %+v", res)
	}

	// Redacting the new secret from the mixed file leaves the ignored one intact.
	w = do("POST", "/api/fix", `{"force":true,"fingerprints":["`+newFP+`"]}`)
	if w.Code != 200 {
		t.Fatalf("fix status %d: %s", w.Code, w.Body)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), fakeGitHub) || strings.Contains(string(b), fakeStripe) {
		t.Fatalf("file after dashboard fix: %q", b)
	}

	w = do("POST", "/api/unignore", `{"fingerprint":"`+oldFP+`"}`)
	if w.Code != 200 {
		t.Fatalf("unignore status %d: %s", w.Code, w.Body)
	}
	res = scanResult{}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Ignored != 0 || len(res.Leaks) != 1 || res.Leaks[0].Fingerprint != oldFP {
		t.Fatalf("after unignore: %+v", res)
	}
}

func TestHookRespectsIgnoredFindings(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	ign := filepath.Join(t.TempDir(), "ignore.json")
	log := writeLog(t, filepath.Join(dir, "session.jsonl"), `{"text":"`+fakeGitHub+`"}`+"\n")
	if err := addIgnored(ign, fingerprint([]byte(fakeGitHub)), "revoked", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	run := func() string {
		in, _ := json.Marshal(map[string]string{"hook_event_name": "Stop", "transcript_path": log})
		var out bytes.Buffer
		if code := runHookWithIgnore(bytes.NewReader(in), &out, state, ign); code != 0 {
			t.Fatalf("exit code %d", code)
		}
		return out.String()
	}

	if got := run(); got != "" {
		t.Fatalf("ignored secret triggered hook warning: %q", got)
	}

	// Adding a non-ignored secret still warns only about the new one.
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"text":"` + fakeStripe + `"}` + "\n")
	f.Close()

	got := run()
	if !strings.Contains(got, Mask(fakeStripe)) || strings.Contains(got, Mask(fakeGitHub)) {
		t.Fatalf("hook output = %q, want only stripe warning", got)
	}
}

func TestRunIgnoreCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ignore.json")
	fp := fingerprint([]byte(fakeGitHub))
	if code := runIgnore(path, []string{"not-a-fp"}, "", ""); code != 2 {
		t.Fatalf("invalid fp exit = %d, want 2", code)
	}
	if code := runIgnore(path, []string{fp}, "test key", ""); code != 0 {
		t.Fatalf("add exit = %d, want 0", code)
	}
	if code := runIgnore(path, nil, "", ""); code != 0 {
		t.Fatalf("list exit = %d, want 0", code)
	}
	if code := runIgnore(path, nil, "", fp); code != 0 {
		t.Fatalf("remove exit = %d, want 0", code)
	}
	entries, err := loadIgnored(path)
	if err != nil || len(entries) != 0 {
		t.Fatalf("after remove = %+v, %v", entries, err)
	}
}
