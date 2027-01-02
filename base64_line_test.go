package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindLineFindsEncodedSecret(t *testing.T) {
	basic := "user=" + fakeAWS
	tests := []struct {
		name string
		enc  string
	}{
		{"standard padded", b64Std(basic)},
		{"standard unpadded", b64StdRaw(basic)},
		{"url-safe padded", b64URL(alphaMarker + basic)},
		{"url-safe unpadded", b64URLRaw(alphaMarker + basic)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := "id=" + tt.enc
			got := FindLine([]byte(line))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Rule.ID != "aws-access-key" || f.Value != fakeAWS {
				t.Fatalf("got %s %q, want aws-access-key %q", f.Rule.ID, f.Value, fakeAWS)
			}
			if f.Start != 3 || f.End != 3+len(tt.enc) {
				t.Errorf("offsets = [%d:%d], want [3:%d]", f.Start, f.End, 3+len(tt.enc))
			}
			if span := line[f.Start:f.End]; span != tt.enc {
				t.Errorf("span = %q, want the whole encoded string", span)
			}
		})
	}
}

func TestFindLinePlainAndEncoded(t *testing.T) {
	enc := b64Std("token=" + fakeGitHub)
	line := "aws=" + fakeAWS + " gh=" + enc
	got := FindLine([]byte(line))
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	if got[0].Rule.ID != "aws-access-key" || got[1].Rule.ID != "github-token" {
		t.Errorf("rules = %s, %s", got[0].Rule.ID, got[1].Rule.ID)
	}
	if got[0].Start >= got[1].Start {
		t.Errorf("findings not sorted: %+v", got)
	}
	if got[0].Value != fakeAWS || got[1].Value != fakeGitHub {
		t.Errorf("values = %q, %q", got[0].Value, got[1].Value)
	}
	if got[0].End > got[1].Start {
		t.Errorf("findings overlap: %+v", got)
	}
}

func TestFindLineMultipleEncoded(t *testing.T) {
	a := b64Std("id=" + fakeAWS)
	b := b64URL(alphaMarker + "gh=" + fakeGitHub)
	c := b64Std("sk_live=" + fakeStripe)
	line := "one=" + a + " two=" + b + " three=" + c
	got := FindLine([]byte(line))
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].End > got[i].Start {
			t.Errorf("findings overlap: %+v and %+v", got[i-1], got[i])
		}
	}
}

func TestFindLineBase64Ignores(t *testing.T) {
	tests := []struct {
		name string
		line string
	}{
		{"clean", `{"output":"nothing to see here, only words and numbers"}`},
		{"valid base64 without secrets", b64Std("ordinary text without any secret")},
		{"malformed padding", strings.TrimSuffix(b64Std("id="+fakeAWS), "=") + "=="},
		{"nested base64", b64Std(b64Std("id=" + fakeAWS))},
		{"placeholder", b64Std("OPENAI_API_KEY=sk-proj-your-key-goes-here-example-xxxxxxxxxxxxxxxxxxxxxxxx")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FindLine([]byte(tt.line)); len(got) != 0 {
				t.Fatalf("got %+v, want nothing", got)
			}
		})
	}
	// A plain secret next to an invalid candidate is still found.
	bad := strings.Repeat("A", 20) + "="
	if got := FindLine([]byte(bad + " " + fakeAWS)); len(got) != 1 || got[0].Value != fakeAWS {
		t.Errorf("plain secret beside a malformed candidate: got %+v", got)
	}
}

func TestFindLineEncodedSecretNotDuplicated(t *testing.T) {
	// Two credentials in one encoded string give one finding, as in the
	// detector. The whole candidate is the span, so redaction is whole.
	line := "x=" + b64Std(fakeAWS+" "+fakeGitHub)
	got := FindLine([]byte(line))
	if len(got) != 1 {
		t.Fatalf("got %d findings, want one per encoded candidate: %+v", len(got), got)
	}
	if got[0].Rule.ID != "aws-access-key" || got[0].Value != fakeAWS {
		t.Errorf("got %s %q, want the first decoded secret", got[0].Rule.ID, got[0].Value)
	}
}

func TestCombineOverlaps(t *testing.T) {
	aws, gh := &rules[0], &rules[1]
	plain := func(s, e int) Finding { return Finding{Rule: aws, Value: "plain", Start: s, End: e} }
	enc := func(s, e int) Finding { return Finding{Rule: gh, Value: "decoded", Start: s, End: e} }
	tests := []struct {
		name       string
		plain, enc []Finding
		start, end int
		rule       *Rule
		value      string
	}{
		{"candidate first plain inside", nil, []Finding{enc(0, 20)}, 0, 20, gh, "decoded"},
		{"plain first candidate inside", []Finding{plain(0, 12)}, []Finding{enc(5, 20)}, 0, 20, aws, "plain"},
		{"plain overlaps candidate start", []Finding{plain(5, 15)}, []Finding{enc(10, 40)}, 5, 40, aws, "plain"},
		{"plain overlaps candidate end", []Finding{plain(35, 45)}, []Finding{enc(10, 40)}, 10, 45, aws, "plain"},
		{"overlapping plain keeps earliest", []Finding{plain(0, 9), plain(4, 12)}, nil, 0, 9, aws, "plain"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := combine(tt.plain, tt.enc)
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Start != tt.start || f.End != tt.end {
				t.Errorf("span = [%d:%d], want [%d:%d]", f.Start, f.End, tt.start, tt.end)
			}
			if f.Rule != tt.rule || f.Value != tt.value {
				t.Errorf("got %s %q, want %s %q", f.Rule.ID, f.Value, tt.rule.ID, tt.value)
			}
		})
	}
}

func TestCombineKeepsSeparateFindings(t *testing.T) {
	got := combine([]Finding{{Rule: &rules[0], Start: 0, End: 5}}, []Finding{
		{Rule: &rules[1], Start: 10, End: 20},
		{Rule: &rules[1], Start: 30, End: 40},
	})
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	// Adjacent spans are not merged.
	got = combine([]Finding{{Rule: &rules[0], Start: 0, End: 10}}, []Finding{{Rule: &rules[1], Start: 10, End: 20}})
	if len(got) != 2 {
		t.Fatalf("adjacent spans: got %d findings, want 2: %+v", len(got), got)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].End > got[i].Start {
			t.Errorf("findings overlap: %+v", got)
		}
	}
}

func TestRedactFindLineBase64(t *testing.T) {
	enc := b64Std("id=" + fakeAWS)
	line := `{"encoded":"` + enc + `","plain":"` + fakeGitHub + `"}`
	if !json.Valid([]byte(line)) {
		t.Fatal("fixture is not valid JSON")
	}
	fs := FindLine([]byte(line))
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	out := string(Redact([]byte(line), fs))
	want := `{"encoded":"[REDACTED:aws-access-key]","plain":"[REDACTED:github-token]"}`
	if out != want {
		t.Errorf("Redact = %q, want %q", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("redacted line is not valid JSON: %s", out)
	}
	for _, s := range []string{enc, fakeAWS, fakeGitHub} {
		if strings.Contains(out, s) {
			t.Errorf("redacted line still holds %q: %s", s, out)
		}
	}
}

// TestFindLineGoogleOAuthSecret checks the token rule that upstream added after
// this feature started. The generic base64 path must support it with no code of
// its own: GOCSPX- plus 28 characters is 35 bytes, above the 15-byte minimum.
func TestFindLineGoogleOAuthSecret(t *testing.T) {
	secret := "GO" + "CSPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
	if len(secret) != 35 {
		t.Fatalf("fixture is %d bytes, want 35", len(secret))
	}
	plain := "GOOGLE_CLIENT_SECRET=" + secret + "\n"
	tests := []struct{ name, line string }{
		{"plain", plain},
		{"standard padded", "x=" + b64Std("client_secret="+secret)},
		{"standard unpadded", "x=" + b64StdRaw("client_secret="+secret)},
		{"url-safe padded", "x=" + b64URL(alphaMarker+"client_secret="+secret)},
		{"url-safe unpadded", "x=" + b64URLRaw(alphaMarker+"client_secret="+secret)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := FindLine([]byte(tt.line))
			if len(fs) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
			}
			f := fs[0]
			if f.Rule.ID != "google-oauth-secret" || f.Value != secret {
				t.Fatalf("got %s %q, want google-oauth-secret %q", f.Rule.ID, f.Value, secret)
			}
			if f.Start >= f.End || f.End > len(tt.line) {
				t.Fatalf("bad span [%d:%d] in a %d-byte line", f.Start, f.End, len(tt.line))
			}
			if tt.name != "plain" {
				want := tt.line[2:] // the encoded candidate starts after "x="
				if span := tt.line[f.Start:f.End]; span != want {
					t.Fatalf("span = %q, want the whole encoded string %q", span, want)
				}
			}
			if got := Mask(f.Value); got != Mask(secret) {
				t.Errorf("Mask = %q, want %q", got, Mask(secret))
			}
		})
	}

	// A JSON line with a plain and an encoded copy groups as one secret.
	line := `{"p":"` + secret + `","e":"` + b64Std("client_secret="+secret) + `"}`
	fs := FindLine([]byte(line))
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	if fs[0].Value != secret || fs[1].Value != secret {
		t.Fatalf("values = %q, %q; want the same secret twice", fs[0].Value, fs[1].Value)
	}
	if fingerprint([]byte(fs[0].Value)) != fingerprint([]byte(fs[1].Value)) {
		t.Error("plain and encoded copies have different fingerprints")
	}
	out := string(Redact([]byte(line), fs))
	want := `{"p":"[REDACTED:google-oauth-secret]","e":"[REDACTED:google-oauth-secret]"}`
	if out != want {
		t.Errorf("Redact = %q, want %q", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("redacted line is not valid JSON: %s", out)
	}
	if strings.Contains(out, secret) || strings.Contains(out, b64Std("client_secret="+secret)) {
		t.Error("redacted line still holds the secret or its encoding")
	}
}

func TestMaskHidesEncodedString(t *testing.T) {
	enc := b64Std("id=" + fakeAWS)
	fs := FindLine([]byte("x=" + enc))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	if got := Mask(fs[0].Value); got != Mask(fakeAWS) {
		t.Errorf("Mask = %q, want the decoded value only: %q", got, Mask(fakeAWS))
	}
	if strings.Contains(Mask(fs[0].Value), enc[:12]) {
		t.Errorf("masked value holds the encoded string: %q", Mask(fs[0].Value))
	}
}

func TestFindWrappedStaysPlain(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	enc := b64Std("id=" + fakeAWS)

	// A single encoded string must not be a wrapped finding.
	if got := FindWrapped([]byte(enc + "\n")); len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
	// A wrapped token and an encoded candidate coexist.
	data := []byte("a=" + first + "\n" + second + " x=" + enc)
	line := FindLine(data)
	if len(line) != 1 || line[0].Rule.ID != "aws-access-key" {
		t.Fatalf("FindLine = %+v, want only the encoded AWS key", line)
	}
	wrapped := FindWrapped(data)
	if len(wrapped) != 1 || wrapped[0].Value != fakeGitHub {
		t.Fatalf("FindWrapped = %+v, want the wrapped GitHub token", wrapped)
	}
	if wrapped[0].Start > line[0].Start {
		t.Errorf("wrapped finding is after the encoded one: %+v", wrapped)
	}
}

func TestRecordFindingsBase64AndWrapped(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	enc := b64Std("id=" + fakeAWS)
	rec := []byte("{\"t\":\"" + first + `\n` + second + "\",\"b\":\"" + enc + "\"}")

	all, ordinary := recordFindings(rec)
	if len(ordinary) != 1 || ordinary[0].Rule.ID != "aws-access-key" {
		t.Fatalf("ordinary = %+v, want only the encoded AWS key", ordinary)
	}
	if len(all) != 2 {
		t.Fatalf("all = %+v, want the GitHub token and the AWS key", all)
	}
	var rulesSeen []string
	for i, f := range all {
		rulesSeen = append(rulesSeen, f.Rule.ID)
		for _, g := range all[i+1:] {
			if f.Start < g.End && g.Start < f.End {
				t.Errorf("findings overlap: %+v and %+v", f, g)
			}
		}
	}
	if strings.Join(rulesSeen, ",") != "github-token,aws-access-key" {
		t.Errorf("rules = %v, want the wrapped token then the encoded key", rulesSeen)
	}
	out := Redact(rec, all)
	if !json.Valid(out) {
		t.Errorf("redacted record is not valid JSON: %s", out)
	}
	if strings.Contains(string(out), enc) {
		t.Errorf("redacted record still holds the encoded candidate: %s", out)
	}
}

var benchLineSink []Finding

func BenchmarkFindLine(b *testing.B) {
	enc := b64Std("id=" + fakeAWS)
	longRun := "x=" + strings.Repeat("ghp_", 3000)
	largeBase64 := b64Std(strings.Repeat("ordinary log text without secrets ", 1200))
	inputs := []struct {
		name string
		line []byte
	}{
		{"plain_log_line", []byte(`{"type":"tool_result","content":"some ordinary log text with words 12345"}`)},
		{"plain_secret", []byte("GITHUB_TOKEN=" + fakeGitHub)},
		{"encoded_secret", []byte("id=" + enc)},
		{"plain_and_encoded", []byte(fakeGitHub + " id=" + enc)},
		{"long_token_run", []byte(longRun)},
		{"large_base64", []byte("x=" + largeBase64)},
	}
	for _, in := range inputs {
		line := in.line
		b.Run(in.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(line)))
			for i := 0; i < b.N; i++ {
				benchLineSink = FindLine(line)
			}
		})
	}
	// The extra cost of the encoded pass on a line with no candidate.
	plainLine := inputs[0].line
	b.Run("plain_log_line/plain_only", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(plainLine)))
		for i := 0; i < b.N; i++ {
			benchLineSink = findPlain(plainLine)
		}
	})
}

func TestScanFileAndRedactFileInheritBase64(t *testing.T) {
	enc := b64Std("id=" + fakeAWS)
	body := `{"encoded":"` + enc + `"}` + "\n" + `{"plain":"` + fakeGitHub + `"}` + "\n"
	p := write(t, t.TempDir(), "log.jsonl", body)

	var vals []string
	if err := ScanFile(p, func(f Finding) { vals = append(vals, f.Value) }); err != nil {
		t.Fatal(err)
	}
	if len(vals) != 2 || vals[0] != fakeAWS || vals[1] != fakeGitHub {
		t.Fatalf("ScanFile values = %q, want the decoded AWS key and the plain GitHub token", vals)
	}

	n, err := RedactFile(t.Context(), p)
	if err != nil || n != 2 {
		t.Fatalf("RedactFile = %d, %v; want 2, nil", n, err)
	}
	got, _ := os.ReadFile(p)
	want := `{"encoded":"[REDACTED:aws-access-key]"}` + "\n" + `{"plain":"[REDACTED:github-token]"}` + "\n"
	if string(got) != want {
		t.Errorf("redacted file = %q, want %q", got, want)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(got), "\n"), "\n") {
		if !json.Valid([]byte(line)) {
			t.Errorf("invalid JSON after redaction: %s", line)
		}
	}
	if strings.Contains(string(got), enc) || strings.Contains(string(got), fakeAWS) {
		t.Error("the encoded candidate or its secret is still in the file")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".agentleak-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}
