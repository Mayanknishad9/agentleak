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

func decodeJSON(t *testing.T, out string, v any) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(v); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, out)
	}
	if dec.More() {
		t.Fatalf("stdout holds more than one JSON document:\n%s", out)
	}
}

func TestRulesJSON(t *testing.T) {
	var out bytes.Buffer
	runRulesTo(&out, true)
	var rules []map[string]any
	decodeJSON(t, out.String(), &rules)
	if len(rules) == 0 || len(rules) != len(ruleDefs) {
		t.Fatalf("got %d rules, want %d", len(rules), len(ruleDefs))
	}
	for _, r := range rules {
		if len(r) != 3 {
			t.Fatalf("rule has keys %v, want only id, name, severity", r)
		}
		for _, k := range []string{"id", "name", "severity"} {
			if v, ok := r[k].(string); !ok || v == "" {
				t.Errorf("rule %v: %s = %v, want non-empty string", r, k, r[k])
			}
		}
	}
}

func TestSourcesJSON(t *testing.T) {
	home := t.TempDir()
	present := filepath.Join(home, ".claude", "projects")
	if err := os.MkdirAll(present, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	runSourcesTo(&out, &errOut, home, false, true)
	var sources []struct {
		Agent string `json:"agent"`
		Path  string `json:"path"`
		Found bool   `json:"found"`
	}
	decodeJSON(t, out.String(), &sources)
	if len(sources) == 0 {
		t.Fatal("no sources in JSON output")
	}
	var sawPresent bool
	for _, s := range sources {
		if strings.HasPrefix(s.Path, home) {
			t.Errorf("path %q leaks the home folder, want ~/...", s.Path)
		}
		if s.Agent == "Claude Code" && s.Path == "~/.claude/projects" && s.Found {
			sawPresent = true
		}
	}
	if !sawPresent {
		t.Errorf("missing found Claude Code source as ~/.claude/projects in:\n%s", out.String())
	}
}

func TestFixJSONRedacts(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log.txt"), "TOKEN="+fakeToken()+"\n")
	var out, errOut bytes.Buffer
	code := runFixToJSON(home, []string{p}, false, true, true, true, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("fix exit = %d, want 0 (stderr=%q, stdout=%q)", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), fakeToken()) {
		t.Fatalf("stdout leaks the secret:\n%s", out.String())
	}
	var got fixResult
	decodeJSON(t, out.String(), &got)
	if got.Redacted < 1 {
		t.Errorf("redacted = %d, want >= 1", got.Redacted)
	}
	if got.Skipped == nil || got.Failed == nil || got.NotRedacted == nil {
		t.Errorf("lists must be [] not null: %+v", got)
	}
	if len(got.Skipped)+len(got.Failed)+len(got.NotRedacted) != 0 {
		t.Errorf("unexpected issues: %+v", got)
	}
	if b, _ := os.ReadFile(p); strings.Contains(string(b), fakeToken()) {
		t.Errorf("token still present after fix: %q", b)
	}
}

func TestFixJSONNothingToRedact(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log.txt"), "nothing here\n")
	var out, errOut bytes.Buffer
	code := runFixToJSON(home, []string{p}, false, true, true, true, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("fix exit = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	var got map[string]any
	decodeJSON(t, out.String(), &got)
	if got["redacted"] != float64(0) {
		t.Errorf("redacted = %v, want 0", got["redacted"])
	}
	for _, k := range []string{"skipped", "failed", "not_redacted"} {
		if list, ok := got[k].([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %v, want []", k, got[k])
		}
	}
}

func TestFixJSONSkippedRecentlyWritten(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log.txt"), "TOKEN="+fakeToken()+"\n")
	var out, errOut bytes.Buffer
	// --yes --json without --force: the file was just written, so it is skipped.
	code := runFixToJSON(home, []string{p}, false, true, false, true, strings.NewReader(""), &out, &errOut)
	if code != 1 {
		t.Fatalf("fix exit = %d, want 1 (secrets left) (stderr=%q)", code, errOut.String())
	}
	var got fixResult
	decodeJSON(t, out.String(), &got)
	if got.Redacted != 0 || len(got.Skipped) != 1 {
		t.Fatalf("got %+v, want redacted 0 and one skipped file", got)
	}
	if got.Skipped[0].Path != "~/log.txt" || got.Skipped[0].Reason == "" {
		t.Errorf("skipped = %+v, want path ~/log.txt with a reason", got.Skipped[0])
	}
}

func TestFixJSONNotRedacted(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "file-history", "log.txt"), "TOKEN="+fakeToken()+"\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := runFixToJSON(home, []string{p}, false, true, true, true, strings.NewReader(""), &out, &errOut)
	if code != 1 {
		t.Fatalf("fix exit = %d, want 1 (secrets left) (stderr=%q)", code, errOut.String())
	}
	var got fixResult
	decodeJSON(t, out.String(), &got)
	if len(got.NotRedacted) != 1 || got.NotRedacted[0].Path != "~/file-history/log.txt" || got.NotRedacted[0].Reason == "" {
		t.Errorf("not_redacted = %+v, want ~/file-history/log.txt with a reason", got.NotRedacted)
	}
}

func TestJSONGuards(t *testing.T) {
	if msg := jsonGuard("fix", true, false); msg == "" {
		t.Error("fix --json without --yes should be rejected")
	}
	if msg := jsonGuard("fix", true, true); msg != "" {
		t.Errorf("fix --yes --json rejected: %s", msg)
	}
	if msg := jsonGuard("serve", true, false); msg == "" {
		t.Error("serve --json should be rejected")
	}
	for _, cmd := range []string{"scan", "rules", "sources"} {
		if msg := jsonGuard(cmd, true, false); msg != "" {
			t.Errorf("%s --json rejected: %s", cmd, msg)
		}
	}

	// fix --json without --yes stops with exit 2, nothing on stdout, no redaction.
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log.txt"), "TOKEN="+fakeToken()+"\n")
	var out, errOut bytes.Buffer
	code := runFixToJSON(home, []string{p}, false, false, true, true, strings.NewReader("y\n"), &out, &errOut)
	if code != 2 {
		t.Fatalf("fix exit = %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want empty", out.String())
	}
	if errOut.Len() == 0 {
		t.Error("stderr should explain the rejection")
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), fakeToken()) {
		t.Errorf("file was redacted despite the guard: %q", b)
	}
}
