package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeGuards(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "projects")
	os.MkdirAll(dir, 0o755)
	secret := "gh" + "p_" + strings.Repeat("A1b2", 9)
	log := filepath.Join(dir, "s.jsonl")
	os.WriteFile(log, []byte(`{"output":"token=`+secret+`"}`+"\n"), 0o600)

	s := newServer(home, nil, "127.0.0.1:7777")
	h := s.routes()
	do := func(method, path, host, token, ctype, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = host
		if token != "" {
			r.Header.Set("X-Agentleak-Token", token)
		}
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	good := "127.0.0.1:7777"

	tests := []struct {
		name, method, path, host, token, ctype, body string
		want                                         int
	}{
		{"page needs no token", "GET", "/", good, "", "", "", 200},
		{"localhost host allowed", "GET", "/", "localhost:7777", "", "", "", 200},
		{"rebinding host refused", "GET", "/", "evil.example:7777", "", "", "", 403},
		{"scan without token", "GET", "/api/scan", good, "", "", "", 403},
		{"scan with wrong token", "GET", "/api/scan", good, "nope", "", "", 403},
		{"fix by GET", "GET", "/api/fix", good, s.token, "", "", 405},
		{"fix as form post", "POST", "/api/fix", good, s.token, "application/x-www-form-urlencoded", "fingerprints=x", 415},
		{"fix unknown fingerprint", "POST", "/api/fix", good, s.token, "application/json", `{"fingerprints":["nope"]}`, 409},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := do(tt.method, tt.path, tt.host, tt.token, tt.ctype, tt.body); w.Code != tt.want {
				t.Fatalf("status %d, want %d: %s", w.Code, tt.want, w.Body)
			}
		})
	}

	w := do("GET", "/api/scan", good, s.token, "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), home) {
		t.Fatalf("scan leaked the secret or the home path: %d %s", w.Code, w.Body)
	}
	var res scanResult
	json.Unmarshal(w.Body.Bytes(), &res)
	if len(res.Leaks) != 1 || res.Leaks[0].RuleID != "github-token" {
		t.Fatalf("leaks = %+v", res.Leaks)
	}

	if got := res.Leaks[0].RotateURL; !strings.HasPrefix(got, "https://docs.github.com/") {
		t.Fatalf("dashboard API lost provider URL: %q", got)
	}
	page := do("GET", "/", good, "", "", "").Body.String()
	for _, required := range []string{`rotationLink(l.rotate_url)`, `target: "_blank"`,
		`rel: "noopener noreferrer"`, `referrerpolicy: "no-referrer"`} {
		if !strings.Contains(page, required) {
			t.Fatalf("dashboard missing %q", required)
		}
	}

	// The file was just written, so it counts as in use unless forced.
	body := `{"fingerprints":["` + res.Leaks[0].Fingerprint + `"]}`
	w = do("POST", "/api/fix", good, s.token, "application/json", body)
	type fixResult struct {
		Redacted int      `json:"redacted"`
		Skipped  []string `json:"skipped"`
	}
	var fix fixResult
	if err := json.Unmarshal(w.Body.Bytes(), &fix); err != nil {
		t.Fatalf("invalid fix response: %v", err)
	}
	if fix.Redacted != 0 || len(fix.Skipped) != 1 || fix.Skipped[0] != res.Leaks[0].Files[0] {
		t.Fatalf("recent file not skipped: %s", w.Body)
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), secret) {
		t.Fatalf("skipped file was changed: %s", b)
	}
	w = do("POST", "/api/fix", good, s.token, "application/json", `{"force":true,"fingerprints":["`+res.Leaks[0].Fingerprint+`"]}`)
	fix = fixResult{}
	if err := json.Unmarshal(w.Body.Bytes(), &fix); err != nil {
		t.Fatalf("invalid fix response: %v", err)
	}
	if fix.Redacted != 1 || len(fix.Skipped) != 0 {
		t.Fatalf("forced fix: %s", w.Body)
	}
	if b, _ := os.ReadFile(log); strings.Contains(string(b), secret) || !strings.Contains(string(b), "[REDACTED:github-token]") {
		t.Fatalf("file after fix: %s", b)
	}
}

func TestListenPortInUse(t *testing.T) {
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	addr := ln.Addr().String()
	_, err = listen(addr)
	if err == nil {
		t.Fatalf("listened twice on %s", addr)
	}
	for _, want := range []string{addr + " is already in use", "Another agentleak serve", "agentleak serve --addr 127.0.0.1:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %s", want, err)
		}
	}
	if strings.Contains(err.Error(), "--addr "+addr) {
		t.Errorf("message suggests the taken address: %s", err)
	}

	// An address this machine doesn't have is another error and keeps its text.
	if _, err := listen("192.0.2.1:7777"); err == nil || strings.Contains(err.Error(), "already in use") {
		t.Errorf("foreign address: %v", err)
	}
}
