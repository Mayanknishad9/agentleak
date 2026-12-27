package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverAgents(t *testing.T) {
	home := t.TempDir()
	codexLog := writeLog(t, filepath.Join(home, ".codex", "sessions", "s.jsonl"), "codex")
	claudeLog := writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), "claude")
	geminiLog := writeLog(t, filepath.Join(home, ".gemini", "tmp", "s.jsonl"), "gemini")
	extraLog := writeLog(t, filepath.Join(t.TempDir(), "extra.log"), "extra")

	pathsOf := func(files []File) map[string]bool {
		m := map[string]bool{}
		for _, f := range files {
			m[f.Path] = true
		}
		return m
	}

	t.Run("one agent", func(t *testing.T) {
		files, err := DiscoverAgents(home, nil, []string{"codex"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := pathsOf(files)
		if len(got) != 1 || !got[codexLog] {
			t.Fatalf("got %v, want only %s", got, codexLog)
		}
	})

	t.Run("two agents and extra path", func(t *testing.T) {
		files, err := DiscoverAgents(home, []string{extraLog}, []string{"codex", "claude-code"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := pathsOf(files)
		if len(got) != 3 || !got[codexLog] || !got[claudeLog] || !got[extraLog] || got[geminiLog] {
			t.Fatalf("got %v, want codex, claude and extra only", got)
		}
	})

	t.Run("unknown agent prints valid ids", func(t *testing.T) {
		_, err := DiscoverAgents(home, nil, []string{"nope"})
		if err == nil {
			t.Fatal("expected error for unknown agent id")
		}
		for _, want := range []string{"unknown agent", "claude-code", "codex", "gemini-cli"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
		if code := runScan(home, nil, []string{"nope"}, false); code != 2 {
			t.Errorf("runScan exit = %d, want 2", code)
		}
		if code := runFix(home, nil, []string{"nope"}, true, true); code != 2 {
			t.Errorf("runFix exit = %d, want 2", code)
		}
	})

	t.Run("no filter keeps all agents", func(t *testing.T) {
		files, err := DiscoverAgents(home, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := pathsOf(files)
		if len(got) != 3 || !got[codexLog] || !got[claudeLog] || !got[geminiLog] {
			t.Fatalf("got %v, want all three agent logs", got)
		}
	})
}

func TestFixAgentLeavesOtherAgentsUntouched(t *testing.T) {
	home := t.TempDir()
	secret := fakeToken()
	codexLog := writeLog(t, filepath.Join(home, ".codex", "sessions", "s.jsonl"), "TOKEN="+secret+"\n")
	claudeLog := writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), "TOKEN="+secret+"\n")

	if code := runFix(home, nil, []string{"codex"}, true, true); code != 0 {
		t.Fatalf("runFix --agent codex exit = %d, want 0", code)
	}
	if b, _ := os.ReadFile(codexLog); strings.Contains(string(b), secret) || !strings.Contains(string(b), "[REDACTED:github-token]") {
		t.Errorf("codex log was not redacted: %q", b)
	}
	if b, _ := os.ReadFile(claudeLog); !strings.Contains(string(b), secret) {
		t.Errorf("claude log was modified when only codex was selected: %q", b)
	}
}

func TestServeRespectsAgentFilter(t *testing.T) {
	home := t.TempDir()
	writeLog(t, filepath.Join(home, ".codex", "sessions", "s.jsonl"), "TOKEN="+fakeGitHub+"\n")
	writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), "TOKEN="+fakeStripe+"\n")

	s := newServer(home, nil, []string{"codex"}, "127.0.0.1:7777")
	r := httptest.NewRequest("GET", "/api/scan", nil)
	r.Host = "127.0.0.1:7777"
	r.Header.Set("X-Agentleak-Token", s.token)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var res scanResult
	if err := json.NewDecoder(bytes.NewReader(w.Body.Bytes())).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.Leaks) != 1 || res.Leaks[0].RuleID != "github-token" {
		t.Fatalf("leaks = %+v, want only codex github-token", res.Leaks)
	}
}
