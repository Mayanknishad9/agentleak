package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestHookBadInput(t *testing.T) {
	if code := runHook(strings.NewReader("not json"), &bytes.Buffer{}, t.TempDir()); code != 1 {
		t.Errorf("exit code %d, want 1: 2 would block Claude", code)
	}
}
