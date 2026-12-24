package main

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Fake secrets are assembled at runtime so the repository itself never holds
// a string that looks like a live credential.
func rep(s string, n int) string { return strings.Repeat(s, n) }

var (
	fakeGitHub    = "gh" + "p_" + rep("A1b2", 9)     // 36 chars after the prefix
	fakeAWS       = "AK" + "IA" + "QWERTYUIOPASDFGH" // 16 chars after the prefix
	fakeAnthropic = "sk-" + "ant-api03-" + rep("Zx9_", 10)
	fakeOpenAI    = "sk-" + "proj-" + rep("Ab3d", 12)
	fakeGoogle    = "AI" + "za" + rep("Sy7Q", 8) + "abc" // 35 chars after the prefix
	fakeSlack     = "xo" + "xb-" + "1234567890-" + rep("aB3", 6)
	fakeStripe    = "sk" + "_live_" + rep("4eC3", 6)
	fakeKubeTok   = rep("eyJhbGciOiJSUzI1NiIsImtpZCI6", 2)
	fakeKey       = "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA" + rep("q8", 20) + "\\n" + rep("Zz", 30) + "\\n-----END RSA PRIVATE KEY-----"
)

func TestFindLine(t *testing.T) {
	tests := []struct {
		name   string
		line   string
		rule   string // "" means nothing should be found
		secret string
	}{
		{"github token in tool output", `{"output":"token=` + fakeGitHub + `"}`, "github-token", fakeGitHub},
		{"aws key id", `export AWS_ACCESS_KEY_ID=` + fakeAWS, "aws-access-key", fakeAWS},
		{"anthropic key", `ANTHROPIC_API_KEY=` + fakeAnthropic, "anthropic-key", fakeAnthropic},
		{"openai project key", `"OPENAI_API_KEY": "` + fakeOpenAI + `"`, "openai-key", fakeOpenAI},
		{"google api key", `key=` + fakeGoogle + `&q=1`, "google-api-key", fakeGoogle},
		{"slack bot token", fakeSlack, "slack-token", fakeSlack},
		{"stripe live key", `sk=` + fakeStripe, "stripe-key", fakeStripe},
		{"kubeconfig token keeps only the value", `    token: ` + fakeKubeTok, "kubeconfig-credential", fakeKubeTok},
		{"database url keeps only the password", `DATABASE_URL=postgres://app:s3cretPass9@db:5432/app`, "db-url-password", "s3cretPass9"},
		{"json-escaped private key is one finding", `{"content":"` + fakeKey + `"}`, "private-key", fakeKey},
		{"token right after an escaped newline", `{"output":"env\n` + fakeGitHub + `\nok"}`, "github-token", fakeGitHub},
		{"aws key after an escaped tab", `{"o":"id\t` + fakeAWS + `"}`, "aws-access-key", fakeAWS},
		{"kubeconfig token in escaped quotes", `{"o":"    token: \"` + fakeKubeTok + `\""}`, "kubeconfig-credential", fakeKubeTok},
		{"token glued to a word is not matched", `xyz` + fakeGitHub, "", ""},
		{"placeholder is ignored", `export OPENAI_API_KEY=sk-proj-your-key-goes-here-example-xxxxxxxxxxxxxxxxxxxxxxxx`, "", ""},
		{"git sha is not a secret", `commit 9f8184f3c2a1b0e7d6c5b4a39281706f5e4d3c2b`, "", ""},
		{"uuid is not a secret", `"sessionId":"b3f1c2d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d"`, "", ""},
		{"prose about tokens is not a secret", `the token: field must be set in kubeconfig`, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FindLine([]byte(tt.line))
			if tt.rule == "" {
				if len(got) != 0 {
					t.Fatalf("found %s %q, want nothing", got[0].Rule.ID, got[0].Value)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			if got[0].Rule.ID != tt.rule || got[0].Value != tt.secret {
				t.Fatalf("got %s %q, want %s %q", got[0].Rule.ID, got[0].Value, tt.rule, tt.secret)
			}
		})
	}
}

func TestRedactKeepsJSONValid(t *testing.T) {
	line := `{"type":"tool_result","content":"env:\nGITHUB_TOKEN=` + fakeGitHub + `\nkey:` + fakeKey + `"}`
	if !json.Valid([]byte(line)) {
		t.Fatal("fixture is not valid JSON")
	}
	out := string(Redact([]byte(line), FindLine([]byte(line))))
	if !json.Valid([]byte(out)) {
		t.Fatalf("redacted line is not valid JSON: %s", out)
	}
	for _, s := range []string{fakeGitHub, "PRIVATE KEY"} {
		if strings.Contains(out, s) {
			t.Errorf("redacted line still contains %q", s)
		}
	}
	for _, s := range []string{"[REDACTED:github-token]", "[REDACTED:private-key]", `"type":"tool_result"`} {
		if !strings.Contains(out, s) {
			t.Errorf("redacted line lacks %q: %s", s, out)
		}
	}
}

func TestMask(t *testing.T) {
	if got := Mask(fakeGitHub); got != fakeGitHub[:6]+"…"+fakeGitHub[len(fakeGitHub)-4:] {
		t.Errorf("Mask = %q", got)
	}
	if got := Mask("s3cretPass9"); got != "s3… (11 chars)" {
		t.Errorf("Mask(short) = %q, want %q", got, "s3… (11 chars)")
	}
	if got := Mask("\x1b[2Jpässwort"); got != "?[… (12 chars)" {
		t.Errorf("Mask(escape) = %q", got)
	}
	if got := Mask("é"); got != "é… (1 chars)" {
		t.Errorf("Mask(one rune) = %q", got)
	}
}

func TestScanGroupsOneSecretAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	a := write(t, dir, "a.jsonl", `{"m":"`+fakeGitHub+`"}`+"\n"+`{"m":"again `+fakeGitHub+`"}`+"\n")
	b := write(t, dir, "b.jsonl", `{"m":"`+fakeGitHub+` and `+fakeAWS+`"}`+"\n")
	write(t, dir, "img.bin", "PNG\x00\x00"+fakeGitHub)

	leaks, scanned, _ := Scan([]File{{"Claude Code", a, 1}, {"Codex", b, 1}, {"Codex", filepath.Join(dir, "img.bin"), 1}})
	if scanned != 3 {
		t.Errorf("scanned %d files, want 3", scanned)
	}
	if len(leaks) != 2 {
		t.Fatalf("got %d leaks, want 2 (one GitHub, one AWS): %+v", len(leaks), leaks)
	}
	// AWS sorts before GitHub by severity.
	if leaks[0].RuleID != "aws-access-key" || leaks[1].RuleID != "github-token" {
		t.Fatalf("order = %s, %s", leaks[0].RuleID, leaks[1].RuleID)
	}
	gh := leaks[1]
	if gh.Count != 3 || len(gh.Files) != 2 || len(gh.Agents) != 2 {
		t.Errorf("github leak: count=%d files=%d agents=%v, want 3, 2, 2 (binary file skipped)", gh.Count, len(gh.Files), gh.Agents)
	}
}

func TestRedactFile(t *testing.T) {
	dir := t.TempDir()
	content := `{"a":"` + fakeAnthropic + `"}` + "\n" + `{"b":"clean"}` + "\n" + `{"c":"` + fakeKey + `"}`
	p := write(t, dir, "s.jsonl", content)

	n, err := RedactFile(p)
	if err != nil || n != 2 {
		t.Fatalf("RedactFile = %d, %v; want 2, nil", n, err)
	}
	got, _ := os.ReadFile(p)
	lines := strings.Split(string(got), "\n")
	if len(lines) != 3 || lines[1] != `{"b":"clean"}` {
		t.Fatalf("lines changed shape: %q", lines)
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("invalid JSON after redaction: %s", l)
		}
	}
	if strings.Contains(string(got), "sk-ant-") {
		t.Error("secret still present")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".agentleak-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}

	clean := write(t, dir, "clean.jsonl", `{"ok":true}`+"\n")
	before, _ := os.Stat(clean)
	if n, err := RedactFile(clean); err != nil || n != 0 {
		t.Fatalf("clean file: %d, %v", n, err)
	}
	after, _ := os.Stat(clean)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("a file with no secrets was rewritten")
	}
}

func TestDiscoverSkipsAgentLoginFiles(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".codex"), "auth.json", `{"token":"`+fakeOpenAI+`"}`)
	s := write(t, filepath.Join(home, ".codex", "sessions", "2026"), "r.jsonl", "{}\n")
	files := Discover(home, nil)
	if len(files) != 1 || files[0].Path != s || files[0].Agent != "Codex" {
		t.Fatalf("Discover = %+v, want only the session file", files)
	}
}

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Reading a window around each keyword must find exactly what reading the
// whole line finds.
func TestFindMatchesWholeLine(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	const chars = `abcXYZ019+/=_-.:" \[;m`
	pad := func() string {
		b := make([]byte, rnd.Intn(700))
		for i := range b {
			b[i] = chars[rnd.Intn(len(chars))]
		}
		return string(b)
	}
	for i, d := range ruleDefs {
		if !d.Token {
			continue
		}
		for n := 0; n < 60; n++ {
			line := pad()
			for k := rnd.Intn(4); k >= 0; k-- {
				line += d.Keywords[rnd.Intn(len(d.Keywords))] + pad()
				line += expandExample(d.Examples.Match[rnd.Intn(len(d.Examples.Match))].Text) + pad()
			}
			got, want := rules[i].find([]byte(line)), rules[i].Re.FindAllSubmatchIndex([]byte(line), -1)
			if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
				t.Fatalf("%s: windows found %v, whole line %v", d.ID, got, want)
			}
		}
	}
}
