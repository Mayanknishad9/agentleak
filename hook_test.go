package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHook(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "session.jsonl")
	add := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	// run returns the message the user would see, empty when there is none.
	run := func(event string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"hook_event_name": event, "transcript_path": log})
		var out bytes.Buffer
		if code := runHook(bytes.NewReader(in), &out, state); code != 0 {
			t.Fatalf("exit code %d", code)
		}
		if out.Len() == 0 {
			return ""
		}
		var msg map[string]string
		if err := json.Unmarshal(out.Bytes(), &msg); err != nil {
			t.Fatalf("output is not JSON: %v", err)
		}
		for _, secret := range []string{fakeGitHub, fakeStripe, fakeAWS} {
			if strings.Contains(out.String(), secret) {
				t.Fatal("an unmasked secret was printed")
			}
		}
		return msg["systemMessage"]
	}
	expect := func(step, got, want string) {
		t.Helper()
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", step, got, want)
		}
	}

	add(log, `{"text":"hello"}`+"\n")
	expect("clean log", run("Stop"), "")
	add(log, `{"text":"`+fakeGitHub+`"}`+"\n")
	expect("new secret", run("Stop"), Mask(fakeGitHub))
	add(log, `{"text":"`+fakeGitHub+`"}`+"\n")
	expect("same secret again", run("Stop"), "")

	// A large tool result has no final newline.
	add(filepath.Join(dir, "session", "tool-results", "a.txt"), "KEY="+fakeStripe)
	expect("tool result", run("Stop"), Mask(fakeStripe))
	expect("tool result again", run("Stop"), "")

	// A line caught while it is being written is read again when it is complete.
	add(log, `{"text":"`+fakeAWS[:8])
	expect("half a line", run("Stop"), "")
	add(log, fakeAWS[8:]+`"}`+"\n")
	expect("rest of the line", run("Stop"), Mask(fakeAWS))

	expect("resume", run("SessionStart"), "")
	expect("after resume", run("Stop"), "3 secret(s)")

	saved, err := filepath.Glob(filepath.Join(state, "*.json"))
	if err != nil || len(saved) != 1 {
		t.Fatalf("state files: %v %v", saved, err)
	}
	b, _ := os.ReadFile(saved[0])
	if bytes.Contains(b, []byte(fakeGitHub)) {
		t.Error("the state file holds a secret")
	}
}

func TestHookWrapped(t *testing.T) {
	gh := len("ghp_")
	dir, state := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "session.jsonl")
	add := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	run := func(event string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"hook_event_name": event, "transcript_path": log})
		var out bytes.Buffer
		if code := runHook(bytes.NewReader(in), &out, state); code != 0 {
			t.Fatalf("exit code %d", code)
		}
		if out.Len() == 0 {
			return ""
		}
		var msg map[string]string
		if err := json.Unmarshal(out.Bytes(), &msg); err != nil {
			t.Fatalf("output is not JSON: %v", err)
		}
		return msg["systemMessage"]
	}

	// Both halves are in the file before the first hook run.
	add(log, fakeGitHub[:gh+18]+"\n"+fakeGitHub[gh+18:]+"\n")
	if got := run("Stop"); !strings.Contains(got, Mask(fakeGitHub)) {
		t.Fatalf("first warning = %q, want the masked token", got)
	}
	if got := run("Stop"); got != "" {
		t.Errorf("second warning = %q, want none", got)
	}

	// One half is written now; the other half is appended before the next run.
	other := "gh" + "p_" + rep("Z9y8", 9)
	add(log, other[:gh+18]+"\n")
	if got := run("Stop"); got != "" {
		t.Errorf("partial warning = %q, want none", got)
	}
	add(log, other[gh+18:]+"\n")
	if got := run("Stop"); !strings.Contains(got, Mask(other)) {
		t.Errorf("completed warning = %q, want the masked token", got)
	}
	if got := run("Stop"); got != "" {
		t.Errorf("repeated warning = %q, want none", got)
	}

	// An escaped-newline token completed across two runs.
	esc := "gh" + "p_" + rep("W4v5", 9)
	add(log, `{"t":"`+esc[:gh+18]+`\n`)
	if got := run("Stop"); got != "" {
		t.Errorf("incomplete escaped warning = %q, want none", got)
	}
	add(log, esc[gh+18:]+`"}`+"\n")
	if got := run("Stop"); !strings.Contains(got, Mask(esc)) {
		t.Errorf("escaped warning = %q, want the masked token", got)
	}
	if got := run("Stop"); got != "" {
		t.Errorf("escaped repeat = %q, want none", got)
	}

	// A physical wrap completed one byte at a time warns only when complete.
	slow := "gh" + "p_" + rep("E6r7", 9)
	add(log, slow[:gh+18]+"\n")
	if got := run("Stop"); got != "" {
		t.Errorf("byte chunk warning = %q, want none", got)
	}
	for i := gh + 18; i < len(slow)-1; i++ {
		add(log, slow[i:i+1])
		if got := run("Stop"); got != "" {
			t.Fatalf("byte chunk %d warning = %q, want none", i, got)
		}
	}
	add(log, slow[len(slow)-1:]+`"`+"\n")
	if got := run("Stop"); !strings.Contains(got, Mask(slow)) {
		t.Errorf("byte completion warning = %q, want the masked token", got)
	}

	// Wrapped token on the final line without a trailing newline.
	last := filepath.Join(dir, "session", "tool-results", "w.txt")
	lastToken := "gh" + "p_" + rep("Q7w6", 9)
	add(last, lastToken[:gh+18]+"\n"+lastToken[gh+18:])
	if got := run("Stop"); !strings.Contains(got, Mask(lastToken)) {
		t.Errorf("final line warning = %q, want the masked token", got)
	}
	if got := run("Stop"); got != "" {
		t.Errorf("final line repeat = %q, want none", got)
	}

	// State files hold offsets and fingerprints only, never secret bytes.
	files, _ := filepath.Glob(filepath.Join(state, "*.json"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if bytes.Contains(b, []byte("ghp_")) || bytes.Contains(b, []byte("A1b2")) || bytes.Contains(b, []byte("Z9y8")) {
			t.Errorf("state file %s holds secret bytes", f)
		}
	}
}

func TestHookBadInput(t *testing.T) {
	if code := runHook(strings.NewReader("not json"), &bytes.Buffer{}, t.TempDir()); code != 1 {
		t.Errorf("exit code %d, want 1: 2 would block Claude", code)
	}
}

// A session's state is kept for a month, and only files agentleak made are
// removed: without the plugin's own folder, the state folder is a cache
// folder shared with other programs.
func TestHookDeletesOldStateFiles(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "session.jsonl")
	old := filepath.Join(state, "0123456789ab.json")
	fresh := filepath.Join(state, "ba9876543210.json")
	other := filepath.Join(state, "settings.json")
	oldDir := filepath.Join(state, "fedcba987654.json")
	for _, p := range []string{old, fresh, other} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-31 * 24 * time.Hour)
	for _, p := range []string{old, oldDir} {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}

	in, _ := json.Marshal(map[string]string{"hook_event_name": "SessionStart", "transcript_path": log})
	var out bytes.Buffer
	if code := runHook(bytes.NewReader(in), &out, state); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("old state file was not deleted: %v", err)
	}
	for _, p := range []string{fresh, other, oldDir} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was deleted: %v", filepath.Base(p), err)
		}
	}
}

// A log the hook cannot read must be named once, without stopping the other
// logs from being checked, and a log that does not exist yet is not an error.
func TestHookReportsUnreadableLog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file permissions do not stop a read on Windows")
	}
	dir, state := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "session.jsonl")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(path string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"hook_event_name": "Stop", "transcript_path": path})
		var out bytes.Buffer
		if code := runHook(bytes.NewReader(in), &out, state); code != 0 {
			t.Fatalf("exit code %d", code)
		}
		if out.Len() == 0 {
			return ""
		}
		var msg map[string]string
		if err := json.Unmarshal(out.Bytes(), &msg); err != nil {
			t.Fatalf("output is not JSON: %v", err)
		}
		return msg["systemMessage"]
	}

	write(log, `{"text":"`+fakeGitHub+`"}`+"\n")
	locked := filepath.Join(dir, "session", "tool-results", "locked.txt")
	write(locked, "KEY="+fakeStripe+"\n")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}

	got := run(log)
	if !strings.Contains(got, "locked.txt") || !strings.Contains(got, "not checked") {
		t.Errorf("unreadable log: got %q, want it named and marked as not checked", got)
	}
	if !strings.Contains(got, Mask(fakeGitHub)) {
		t.Errorf("the readable log was not checked: got %q", got)
	}
	if strings.Contains(got, dir) {
		t.Errorf("the warning printed the full path: %q", got)
	}

	if got := run(log); got != "" {
		t.Errorf("second turn: got %q, want no repeat of the same warning", got)
	}
	if got := run(filepath.Join(dir, "not-written.jsonl")); got != "" {
		t.Errorf("missing log: got %q, want nothing", got)
	}
}
