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
	fakeXai       = "xa" + "i-" + rep("Ab3d", 20)
	fakeGoogle    = "AI" + "za" + rep("Sy7Q", 8) + "abc" // 35 chars after the prefix
	fakeSlack     = "xo" + "xb-" + "1234567890-" + rep("aB3", 6)
	fakeStripe    = "sk" + "_live_" + rep("4eC3", 6)
	fakeKubeTok   = rep("eyJhbGciOiJSUzI1NiIsImtpZCI6", 2)
	fakeKey       = "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA" + rep("q8", 20) + "\\n" + rep("Zz", 30) + "\\n-----END RSA PRIVATE KEY-----"
	fakeDockerPAT = "dck" + "r_pat_" + rep("Ab3_-xY9z", 3)
	fakeDockerOAT = "dck" + "r_oat_" + rep("Qw7-_z9K", 4)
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
		{"xai api key", `XAI_API_KEY=` + fakeXai, "xai-key", fakeXai},
		{"google api key", `key=` + fakeGoogle + `&q=1`, "google-api-key", fakeGoogle},
		{"slack bot token", fakeSlack, "slack-token", fakeSlack},
		{"stripe live key", `sk=` + fakeStripe, "stripe-key", fakeStripe},
		{"kubeconfig token keeps only the value", `    token: ` + fakeKubeTok, "kubeconfig-credential", fakeKubeTok},
		{"database url keeps only the password", `DATABASE_URL=postgres://app:s3cretPass9@db:5432/app`, "db-url-password", "s3cretPass9"},
		{"json-escaped private key is one finding", `{"content":"` + fakeKey + `"}`, "private-key", fakeKey},
		{"token right after an escaped newline", `{"output":"env\n` + fakeGitHub + `\nok"}`, "github-token", fakeGitHub},
		{"aws key after an escaped tab", `{"o":"id\t` + fakeAWS + `"}`, "aws-access-key", fakeAWS},
		{"kubeconfig token in escaped quotes", `{"o":"    token: \"` + fakeKubeTok + `\""}`, "kubeconfig-credential", fakeKubeTok},
		{"docker hub personal token", `DOCKERHUB_TOKEN=` + fakeDockerPAT, "docker-hub-token", fakeDockerPAT},
		{"docker hub organization token", `DOCKERHUB_TOKEN=` + fakeDockerOAT, "docker-hub-token", fakeDockerOAT},
		{"short docker hub token is not matched", `DOCKERHUB_TOKEN=dckr_pat_` + rep("Ab3_-xY9z", 2), "", ""},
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

func TestFindWrapped(t *testing.T) {
	gh := len("ghp_")
	aws := 4
	tests := []struct {
		name  string
		input string
		rule  string
		value string
	}{
		{"split by LF", fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:], "github-token", fakeGitHub},
		{"split by CRLF", fakeGitHub[:gh+18] + "\r\n" + fakeGitHub[gh+18:], "github-token", fakeGitHub},
		{"split by JSON newline", `{"t":"` + fakeGitHub[:gh+18] + `\n` + fakeGitHub[gh+18:] + `"}`, "github-token", fakeGitHub},
		{"split by JSON CRLF", `{"t":"` + fakeGitHub[:gh+18] + `\r\n` + fakeGitHub[gh+18:] + `"}`, "github-token", fakeGitHub},
		{"split right after prefix", "ghp_\n" + fakeGitHub[gh:], "github-token", fakeGitHub},
		{"split after prefix in JSON", `{"t":"ghp_\n` + fakeGitHub[gh:] + `"}`, "github-token", fakeGitHub},
		{"wrapped with text around it", "token=" + fakeGitHub[:gh+10] + "\n" + fakeGitHub[gh+10:] + " ok", "github-token", fakeGitHub},
		{"wrapped AWS key id", "id=" + fakeAWS[:aws] + "\n" + fakeAWS[aws:], "aws-access-key", fakeAWS},
		{"wrapped AWS key id in JSON", `{"id":"` + fakeAWS[:aws] + `\n` + fakeAWS[aws:] + `"}`, "aws-access-key", fakeAWS},
		{"UTF-8 text before wrapped token", "héllo→ " + fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:], "github-token", fakeGitHub},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FindWrapped([]byte(tt.input))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Rule.ID != tt.rule || f.Value != tt.value {
				t.Fatalf("got %s %q, want %s %q", f.Rule.ID, f.Value, tt.rule, tt.value)
			}
		})
	}
}

func TestFindWrappedOffsets(t *testing.T) {
	gh := len("ghp_")
	prefix := "héllo→ " // 9 runes, more bytes
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	tests := []struct {
		name     string
		input    string
		sep      string
		tokenOff int // byte offset in input where the token starts
	}{
		{"LF", prefix + first + "\n" + second, "\n", len(prefix)},
		{"CRLF", prefix + first + "\r\n" + second, "\r\n", len(prefix)},
		{"JSON newline", `{"a":"x","t":"` + first + `\n` + second + `"}`, `\n`, len(`{"a":"x","t":"`)},
		{"JSON CRLF", `{"t":"` + first + `\r\n` + second + `"}`, `\r\n`, len(`{"t":"`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := []byte(tt.input)
			got := FindWrapped(data)
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			wantStart := tt.tokenOff
			wantEnd := wantStart + len(fakeGitHub) + len(tt.sep)
			if f.Value != fakeGitHub {
				t.Errorf("Value = %q, want %q", f.Value, fakeGitHub)
			}
			if f.Start != wantStart || f.End != wantEnd {
				t.Fatalf("offsets = [%d:%d], want [%d:%d]", f.Start, f.End, wantStart, wantEnd)
			}
			if want := first + tt.sep + second; string(data[f.Start:f.End]) != want {
				t.Errorf("span = %q, want %q", data[f.Start:f.End], want)
			}
		})
	}
}

func TestFindWrappedLeavesOrdinaryFindings(t *testing.T) {
	// A complete token and a separate wrapped token of the same rule both exist.
	other := "gh" + "p_" + rep("Z9y8", 9)
	data := "first=" + fakeGitHub + "\nsecond=" + other[:22] + "\n" + other[22:]
	ordinary := FindLine([]byte(data))
	if len(ordinary) != 1 || ordinary[0].Rule.ID != "github-token" || ordinary[0].Value != fakeGitHub {
		t.Fatalf("ordinary findings = %+v, want only the complete GitHub token", ordinary)
	}
	wrapped := FindWrapped([]byte(data))
	if len(wrapped) != 1 || wrapped[0].Rule.ID != "github-token" || wrapped[0].Value != other {
		t.Fatalf("wrapped findings = %+v, want only the wrapped GitHub token", wrapped)
	}
	if wrapped[0].Start != strings.Index(data, other[:22]) {
		t.Errorf("wrapped Start = %d, want %d", wrapped[0].Start, strings.Index(data, other[:22]))
	}
}

func TestFindWrappedNoOverlap(t *testing.T) {
	data := "a=" + fakeGitHub + "\nb=" + fakeAWS[:4] + "\n" + fakeAWS[4:] + "\nc=" + fakeGitHub[:12] + "\n" + fakeGitHub[12:]
	got := FindWrapped([]byte(data))
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	for i, f := range got {
		if f.Start < 0 || f.End > len(data) || f.Start >= f.End {
			t.Errorf("finding %d has bad offsets [%d:%d]", i, f.Start, f.End)
		}
		for _, g := range got[i+1:] {
			if f.Start < g.End && g.Start < f.End {
				t.Errorf("findings overlap: %+v and %+v", f, g)
			}
		}
	}
	if got[0].Rule.ID != "aws-access-key" || got[1].Rule.ID != "github-token" {
		t.Errorf("findings not sorted by position: %+v", got)
	}
}

func TestFindWrappedDoesNotExtendCompleteToken(t *testing.T) {
	// Joining would turn a complete token into a longer valid match. The
	// complete token already matched, so no wrapped finding may appear.
	for _, next := range []string{"A1b2", "extra", "word"} {
		data := fakeGitHub + "\n" + next
		if got := FindWrapped([]byte(data)); len(got) != 0 {
			t.Errorf("next=%q: got %+v, want nothing", next, got)
		}
	}
}

func TestFindWrappedIgnores(t *testing.T) {
	gh := len("ghp_")
	tests := []struct {
		name  string
		input string
	}{
		{"complete token on second line", "clean\n" + fakeGitHub},
		{"complete token before newline and next word", fakeGitHub + "\nA1b2A1b2"},
		{"partial token then unrelated text", "ghp_" + rep("A1b2", 5) + "\nhello world"},
		{"wrapped placeholder", "ghp_\n" + rep("example", 6)},
		{"needs two LF separators", fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:gh+25] + "\n" + fakeGitHub[gh+25:]},
		{"needs two JSON separators", `{"t":"` + fakeGitHub[:gh+18] + `\n` + fakeGitHub[gh+18:gh+25] + `\n` + fakeGitHub[gh+25:] + `"}`},
		{"escaped literal backslash n", fakeGitHub[:gh+18] + `\\n` + fakeGitHub[gh+18:]},
		{"unrelated JSONL records", `{"token":"ghp_"}` + "\n" + `{"next":"` + rep("A1b2", 9) + `"}`},
		{"unrelated JSON fields", `{"token":"ghp_","next":"` + rep("A1b2", 9) + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FindWrapped([]byte(tt.input)); len(got) != 0 {
				t.Fatalf("got %+v, want nothing", got)
			}
		})
	}
}

func TestFindWrappedSizeLimit(t *testing.T) {
	big := strings.Repeat("x", maxWrappedSize)
	data := big + "\n" + fakeGitHub[:12] + "\n" + fakeGitHub[12:]
	if len(data) <= maxWrappedSize {
		t.Fatal("fixture is not larger than the limit")
	}
	if got := FindWrapped([]byte(data)); len(got) != 0 {
		t.Fatalf("got %+v, want nothing for a buffer over the limit", got)
	}
}

func TestRedactWrappedEscapedNewlineKeepsJSONValid(t *testing.T) {
	gh := len("ghp_")
	line := `{"type":"tool_result","token":"` + fakeGitHub[:gh+18] + `\n` + fakeGitHub[gh+18:] + `"}`
	if !json.Valid([]byte(line)) {
		t.Fatal("fixture is not valid JSON")
	}
	fs := FindWrapped([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	out := string(Redact([]byte(line), fs))
	if !json.Valid([]byte(out)) {
		t.Fatalf("redacted line is not valid JSON: %s", out)
	}
	if strings.Contains(out, "ghp_") || strings.Contains(out, "A1b2") {
		t.Errorf("redacted line still holds the token: %s", out)
	}
	for _, want := range []string{"[REDACTED:github-token]", `"type":"tool_result"`} {
		if !strings.Contains(out, want) {
			t.Errorf("redacted line lacks %q: %s", want, out)
		}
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

	n, err := RedactFile(t.Context(), p)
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
	if n, err := RedactFile(t.Context(), clean); err != nil || n != 0 {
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

func TestFindWrappedKeywordSplit(t *testing.T) {
	gh := len("ghp_")
	// Split inside the keyword itself: gh<LF>p_...
	data := "x gh\n" + fakeGitHub[2:]
	got := FindWrapped([]byte(data))
	if len(got) != 1 || got[0].Value != fakeGitHub || got[0].Rule.ID != "github-token" {
		t.Fatalf("got %+v, want the wrapped GitHub token", got)
	}
	if got[0].Start != strings.Index(data, "gh") || got[0].End != len(data) {
		t.Errorf("offsets = [%d:%d], want [%d:%d]", got[0].Start, got[0].End, strings.Index(data, "gh"), len(data))
	}
	// Split inside a JSON-escaped keyword: gh\np_...
	jsonData := `{"t":"gh\n` + fakeGitHub[2:] + `"}`
	if got := FindWrapped([]byte(jsonData)); len(got) != 1 || got[0].Value != fakeGitHub {
		t.Fatalf("JSON split keyword: got %+v, want the wrapped GitHub token", got)
	}
	// The separator can also fall before a mid-token keyword, as in a legacy
	// OpenAI key or the numeric user ID of a Telegram bot token.
	legacyOpenAI := "sk-" + rep("A1b2", 5) + "T3BlbkFJ" + rep("C3d4", 5)
	legacyData := "key=" + legacyOpenAI[:8] + "\n" + legacyOpenAI[8:]
	got = FindWrapped([]byte(legacyData))
	if len(got) != 1 || got[0].Rule.ID != "openai-key" || got[0].Value != legacyOpenAI {
		t.Fatalf("legacy OpenAI split: got %+v, want %q", got, legacyOpenAI)
	}
	telegram := "1234567890:A" + "A" + rep("hJ5k", 8) + "x"
	telegramData := "bot=" + telegram[:9] + "\n" + telegram[9:]
	got = FindWrapped([]byte(telegramData))
	if len(got) != 1 || got[0].Rule.ID != "telegram-bot-token" || got[0].Value != telegram {
		t.Fatalf("telegram split before keyword: got %+v, want %q", got, telegram)
	}
	_ = gh
}

func TestFindWrappedOrdinaryDoesNotSuppressOtherRule(t *testing.T) {
	gh := len("ghp_")
	data := "aws=" + fakeAWS + "\ngh=" + fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:]
	wrapped := FindWrapped([]byte(data))
	if len(wrapped) != 1 || wrapped[0].Rule.ID != "github-token" || wrapped[0].Value != fakeGitHub {
		t.Fatalf("got %+v, want the wrapped GitHub token", wrapped)
	}
	ordinary := FindLine([]byte(data))
	if len(ordinary) != 1 || ordinary[0].Value != fakeAWS {
		t.Fatalf("ordinary = %+v, want only the complete AWS key", ordinary)
	}
}

func TestFindWrappedMultipleSameRule(t *testing.T) {
	gh := len("ghp_")
	other := "gh" + "p_" + rep("Z9y8", 9)
	data := "a=" + fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + " b=" + other[:gh+18] + "\n" + other[gh+18:]
	got := FindWrapped([]byte(data))
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	if got[0].Value != fakeGitHub || got[1].Value != other {
		t.Errorf("values = %q, %q", got[0].Value, got[1].Value)
	}
	if got[0].End > got[1].Start {
		t.Errorf("findings overlap: %+v, %+v", got[0], got[1])
	}
}

func TestFindWrappedAdjacentCandidates(t *testing.T) {
	gh := len("ghp_")
	// One line holds the end of token A and the start of token B. Both
	// candidates cross different separators and their windows overlap.
	data := fakeGitHub[:gh+12] + "\n" + fakeGitHub[gh+12:gh+24] + fakeAWS[:3] + "\n" + fakeGitHub[gh+24:] + fakeAWS[3:]
	// This layout does not form either token, so it must report nothing.
	if got := FindWrapped([]byte(data)); len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
	// A clean adjacent layout finds both without duplicates.
	data = fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + "\n" + fakeAWS[:4] + "\n" + fakeAWS[4:]
	got := FindWrapped([]byte(data))
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Rule.ID == "github-token" && f.Value != fakeGitHub {
			t.Errorf("bad github value %q", f.Value)
		}
		if f.Rule.ID == "aws-access-key" && f.Value != fakeAWS {
			t.Errorf("bad aws value %q", f.Value)
		}
	}
}

func TestFindWrappedCompleteTokenNotExtendedBackward(t *testing.T) {
	for _, input := range []string{
		"word=\n" + fakeGitHub,
		"ghp\n" + fakeGitHub,
		"x" + fakeAWS + "\n" + fakeGitHub,
	} {
		if got := FindWrapped([]byte(input)); len(got) != 0 {
			t.Errorf("input %q: got %+v, want nothing", input, got)
		}
	}
}

func TestNewlineSeparatorsBackslashRuns(t *testing.T) {
	tests := []struct {
		input string
		want  [][2]int
	}{
		{"a\\nb", [][2]int{{1, 3}}},
		{"a\\\\nb", nil},
		{"a\\\\\\nb", [][2]int{{3, 5}}},
		{"a\\r\\nb", [][2]int{{1, 5}}},
		{"a\\\\r\\\\nb", nil},
		{"a\\rb", nil},
		{"a\r\nb", [][2]int{{1, 3}}},
	}
	for _, tt := range tests {
		got := newlineSeparators([]byte(tt.input))
		if len(got) != len(tt.want) {
			t.Errorf("%q: got %v, want %v", tt.input, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("%q: got %v, want %v", tt.input, got, tt.want)
			}
		}
	}
}

func TestFindWrappedOddBackslashRunDoesNotRebuild(t *testing.T) {
	gh := len("ghp_")
	// Three backslashes before n: the last backslash starts a JSON newline,
	// but the first two stay in the joined text, so the token is not valid.
	data := fakeGitHub[:gh+18] + `\\\n` + fakeGitHub[gh+18:]
	if got := FindWrapped([]byte(data)); len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
}

func TestRedactWrappedPreservesSurroundingText(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	tests := []struct {
		name, input, want string
	}{
		{"LF", "before=" + first + "\n" + second + " after", "before=[REDACTED:github-token] after"},
		{"CRLF", "before=" + first + "\r\n" + second + " after", "before=[REDACTED:github-token] after"},
		{"JSON newline", `{"a":"1","t":"` + first + `\n` + second + `","b":"x"}`, `{"a":"1","t":"[REDACTED:github-token]","b":"x"}`},
		{"JSON CRLF", `{"t":"` + first + `\r\n` + second + `"}`, `{"t":"[REDACTED:github-token]"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := FindWrapped([]byte(tt.input))
			if len(fs) != 1 {
				t.Fatalf("got %d findings, want 1", len(fs))
			}
			if got := string(Redact([]byte(tt.input), fs)); got != tt.want {
				t.Errorf("Redact = %q, want %q", got, tt.want)
			}
		})
	}
}

var benchSink []Finding

func benchInputs() []struct {
	name string
	data []byte
} {
	gh := len("ghp_")
	wrapped := func(s string) string { return s[:len(s)/2] + "\n" + s[len(s)/2:] }
	wrappedToken := wrapped(fakeGitHub)
	pad := func(s string, n int) string {
		if len(s) >= n {
			return s[:n]
		}
		return s + strings.Repeat("a", n-len(s))
	}
	line := "some ordinary log line with words and numbers 12345\n"
	return []struct {
		name string
		data []byte
	}{
		{"plain_text_no_separators", []byte(strings.Repeat("ordinary log text without any newline characters 12345 ", 1200)[:maxWrappedSize])},
		{"many_physical_newlines", []byte(strings.Repeat(line, maxWrappedSize/len(line)))},
		{"dense_json_escaped_newlines", []byte(strings.Repeat(`foo\n`, maxWrappedSize/5))},
		{"dense_keywords_and_separators", []byte(strings.Repeat("ghp_\n", maxWrappedSize/5))},
		{"wrapped_token_near_end", []byte(strings.Repeat(line, maxWrappedSize/len(line)-3) + "value=" + wrappedToken)},
		{"near_size_limit", []byte(pad("a", maxWrappedSize-len(wrappedToken)) + wrappedToken)},
		{"multiple_wrapped_tokens", []byte(wrapped(fakeGitHub) + "\n" + wrapped(fakeAWS) + "\n" + wrapped(fakeGitHub[:gh+18]+"Z9y8"+fakeGitHub[gh+22:]) + "\n" + wrapped(fakeAWS))},
	}
}

func BenchmarkFindWrapped(b *testing.B) {
	for _, in := range benchInputs() {
		data := in.data
		b.Run(in.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				benchSink = FindWrapped(data)
			}
		})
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

func TestKeywordsInMatchesPlainSearch(t *testing.T) {
	var all []string
	for _, r := range rules {
		all = append(all, r.Keywords...)
	}
	rnd := rand.New(rand.NewSource(1))
	for n := 0; n < 20000; n++ {
		var text string
		for i := rnd.Intn(6); i > 0; i-- {
			k := all[rnd.Intn(len(all))]
			from := rnd.Intn(2) * rnd.Intn(len(k)) // whole keywords and cut ones, also next to each other
			text += k[from:] + "x "[:rnd.Intn(3)]
		}
		present := keywordsIn([]byte(text))
		for _, k := range all {
			if got, want := present.any([]string{k}), strings.Contains(text, k); got != want {
				t.Fatalf("keyword %q in %q: got %v, want %v", k, text, got, want)
			}
		}
	}
}

// TestDatabricksTokenBoundaries covers Databricks-specific multi-token,
// punctuation, JSON-escape, and wrapped-token cases that single-match YAML
// examples cannot express. Note: because Go RE2 lacks lookahead and token
// rules keep zero-width trailing \b to avoid dropping adjacent tokens such as
// T1,T2 or T1\nT2, malformed hyphen suffixes (e.g. T-20, T-foo, T-) backtrack
// to the 36-char token prefix.
func TestDatabricksTokenBoundaries(t *testing.T) {
	tok1 := "da" + "pi" + rep("a1b2c3d4", 4)
	tok2 := "da" + "pi" + rep("0123456789abcdef", 2)

	lineTests := []struct {
		name string
		line string
		want []string
	}{
		{"trailing period", "token is " + tok1 + ".", []string{tok1}},
		{"trailing comma", tok1 + ", next", []string{tok1}},
		{"trailing colon", tok1 + ":ok", []string{tok1}},
		{"trailing single quote", `'` + tok1 + `'`, []string{tok1}},
		{"trailing closing brackets", "(" + tok1 + ") [" + tok2 + "] {" + tok1 + "-2}", []string{tok1, tok2, tok1 + "-2"}},
		{"trailing whitespace", tok1 + " \t", []string{tok1}},
		{"JSON escaped newline with -2", `{"output":"env\n` + tok1 + `-2\nok"}`, []string{tok1 + "-2"}},
		{"adjacent comma separated", tok1 + "," + tok2, []string{tok1, tok2}},
		{"adjacent semicolon separated", tok1 + ";" + tok2, []string{tok1, tok2}},
		{"adjacent colon separated", tok1 + ":" + tok2, []string{tok1, tok2}},
		{"adjacent space separated", tok1 + " " + tok2, []string{tok1, tok2}},
		{"adjacent quoted", `"` + tok1 + `","` + tok2 + `"`, []string{tok1, tok2}},
		{"adjacent with -2 suffix", tok1 + "-2," + tok2 + "-2", []string{tok1 + "-2", tok2 + "-2"}},
		{"adjacent JSON escaped newline", `{"o":"` + tok1 + `\n` + tok2 + `"}`, []string{tok1, tok2}},
	}

	for _, tt := range lineTests {
		t.Run(tt.name, func(t *testing.T) {
			fs := FindLine([]byte(tt.line))
			var got []string
			for _, f := range fs {
				if f.Rule.ID == "databricks-token" {
					got = append(got, f.Value)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("FindLine(%q) = %q, want %q", tt.line, got, tt.want)
			}
		})
	}

	wrappedTests := []struct {
		name  string
		input string
		want  string
	}{
		{"LF wrapped plain", "token=" + tok1[:20] + "\n" + tok1[20:], tok1},
		{"LF wrapped with -2", "token=" + tok1[:20] + "\n" + tok1[20:] + "-2", tok1 + "-2"},
		{"JSON newline wrapped with -2", `{"t":"` + tok1[:20] + `\n` + tok1[20:] + `-2"}`, tok1 + "-2"},
		{"split keyword", "da\npi" + tok1[4:], tok1},
	}

	for _, tt := range wrappedTests {
		t.Run(tt.name, func(t *testing.T) {
			fs := FindWrapped([]byte(tt.input))
			if len(fs) != 1 || fs[0].Rule.ID != "databricks-token" || fs[0].Value != tt.want {
				t.Fatalf("FindWrapped(%q) = %+v, want databricks-token %q", tt.input, fs, tt.want)
			}
		})
	}
}
