package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// boundaryOverlapFixture returns two records. a ends in "gh"; b is one URL-safe
// base64 candidate that starts with "p_" and decodes to fakeSlack. Removing the
// newline between them makes "gh" + the candidate a wrapped github token, so a
// wrapped finding would overlap the whole base64 candidate in b.
func boundaryOverlapFixture(t *testing.T) (a, b, enc string) {
	t.Helper()
	dec := []byte{0xA7, 0xF1}
	dec = append(dec, []byte(" "+fakeSlack+" ordinary filler text here 0123456789")...)
	for len(dec)%3 != 0 {
		dec = append(dec, 'x')
	}
	enc = base64.URLEncoding.EncodeToString(dec)
	if !strings.HasPrefix(enc, "p_") || len(enc) < 36 || strings.ContainsAny(enc, "-+/=") {
		t.Fatalf("bad fixture %q", enc)
	}
	return "gh\n", enc + "\n", enc
}

func TestBoundaryWrappedOverCandidateStart(t *testing.T) {
	a, b, enc := boundaryOverlapFixture(t)
	joined := a + b
	wrapped := FindWrapped([]byte(joined))
	if len(wrapped) != 1 || wrapped[0].Rule.ID != "github-token" {
		t.Fatalf("FindWrapped(joined) = %+v, want the wrapped github token", wrapped)
	}
	if wrapped[0].Start >= len(a) || wrapped[0].End <= len(a) {
		t.Fatalf("wrapped finding %+v does not cross the boundary", wrapped[0])
	}
	allA, ordA := recordFindings([]byte(a))
	allB, ordB := recordFindings([]byte(b))
	if len(allA) != 0 {
		t.Fatalf("record A findings = %+v, want none", allA)
	}
	if len(ordB) != 1 || ordB[0].Rule.ID != "slack-token" || ordB[0].Value != fakeSlack {
		t.Fatalf("record B findings = %+v, want the decoded Slack token", ordB)
	}
	if len(allB) != 1 || allB[0].Start != 0 || allB[0].End != len(enc) {
		t.Fatalf("record B all = %+v, want the whole candidate [0:%d]", allB, len(enc))
	}
	// The wrapped finding overlaps the candidate, so the boundary planner
	// drops it before planRecord sees it.
	if cross := boundaryFindings([]byte(a), []byte(b), ordA, ordB); len(cross) != 0 {
		t.Fatalf("boundaryFindings = %+v, want none over the candidate", cross)
	}

	p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), joined)
	if got := scanFileValues(t, p); len(got) != 1 || got[0] != fakeSlack {
		t.Fatalf("ScanFile values = %q, want the decoded Slack token", got)
	}
	n, err := RedactFile(t.Context(), p)
	if err != nil || n != 1 {
		t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
	}
	want := "gh\n[REDACTED:slack-token]\n"
	got, _ := os.ReadFile(p)
	if string(got) != want {
		t.Errorf("redacted = %q, want %q", got, want)
	}
	if strings.Contains(string(got), enc) || strings.Contains(string(got), fakeSlack) || strings.Contains(string(got), "p_Ege") {
		t.Error("the candidate or its secret is still in the file")
	}
	// A second run must change nothing and find nothing.
	n, err = RedactFile(t.Context(), p)
	if err != nil || n != 0 {
		t.Fatalf("second RedactFile = %d, %v; want 0, nil", n, err)
	}
	if again, _ := os.ReadFile(p); string(again) != want {
		t.Errorf("second fix changed the file: %q", again)
	}
	if left := scanFileValues(t, p); len(left) != 0 {
		t.Errorf("after redaction ScanFile found %q", left)
	}
}

func TestBoundaryWrappedOverCandidateUTF16(t *testing.T) {
	a, b, enc := boundaryOverlapFixture(t)
	want := "gh\n[REDACTED:slack-token]\n"
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), toUTF16(order, mark+a+b))
			if got := scanFileValues(t, p); len(got) != 1 || got[0] != fakeSlack {
				t.Fatalf("ScanFile values = %q, want the decoded Slack token", got)
			}
			n, err := RedactFile(t.Context(), p)
			if err != nil || n != 1 {
				t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
			}
			got, _ := os.ReadFile(p)
			if string(got) != toUTF16(order, mark+want) {
				t.Errorf("redacted = %q, want %q", got, toUTF16(order, mark+want))
			}
			var bom []byte
			bom = order.AppendUint16(bom, 0xFEFF)
			if !strings.HasPrefix(string(got), string(bom)) {
				t.Errorf("BOM changed: file starts with % x", got[:2])
			}
			for _, bad := range []string{enc, fakeSlack} {
				if strings.Contains(string(got), bad) {
					t.Errorf("redacted file still holds %q", bad)
				}
			}
			if n, err := RedactFile(t.Context(), p); err != nil || n != 0 {
				t.Fatalf("second RedactFile = %d, %v; want 0, nil", n, err)
			}
			if left := scanFileValues(t, p); len(left) != 0 {
				t.Errorf("after redaction ScanFile found %q", left)
			}
		})
	}
}

// A plain token that overlaps a base64 candidate can also end inside it, while
// a second plain token starts inside the candidate and runs past its end. All
// three recognized ranges must be covered by the redaction span.
func transitiveOverlapFixture(t *testing.T) (line, candidate string) {
	t.Helper()
	// Every 4 characters of the candidate are one valid URL-safe base64 group.
	// They put "ghp_" + 40 A's + "-" inside the candidate, then a block that
	// decodes to fakeAWS followed by "-" (so the AWS word boundary holds), and
	// end with 8 digits that start a telegram token continuing past the end.
	secretBlock := base64.URLEncoding.EncodeToString([]byte(fakeAWS + "-"))
	if len(secretBlock)%4 != 0 || strings.ContainsAny(secretBlock, "+/=") {
		t.Fatalf("bad secret block %q", secretBlock)
	}
	candidate = "ghp_" + strings.Repeat("AAAA", 10) + "-AAA" +
		"AAAA" + secretBlock + "AAA-" + "12345678"
	if len(candidate) != 92 {
		t.Fatalf("candidate length = %d, want 92", len(candidate))
	}
	rest := ":AA" + strings.Repeat("hJ5k", 8) + "x"
	line = "x=" + candidate + rest

	plain := findPlain([]byte(line))
	if len(plain) != 2 || plain[0].Rule.ID != "github-token" || plain[1].Rule.ID != "telegram-bot-token" {
		t.Fatalf("plain findings = %+v, want github-token then telegram-bot-token", plain)
	}
	enc := findBase64([]byte(line))
	if len(enc) != 1 || enc[0].Rule.ID != "aws-access-key" || enc[0].Value != fakeAWS {
		t.Fatalf("base64 findings = %+v, want the decoded AWS key", enc)
	}
	if !(plain[0].End < enc[0].End) || !(plain[1].Start < enc[0].End && plain[1].End > enc[0].End) {
		t.Fatalf("layout is not transitive: plain=%+v enc=%+v", plain, enc)
	}
	return line, candidate
}

func TestTransitiveBase64OverlapCoversAll(t *testing.T) {
	line, candidate := transitiveOverlapFixture(t)
	fs := FindLine([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("FindLine = %+v, want one merged span", fs)
	}
	if fs[0].Start != 2 || fs[0].End != len(line) {
		t.Fatalf("span = [%d:%d], want [2:%d] to cover candidate and both plain tokens", fs[0].Start, fs[0].End, len(line))
	}
	out := string(Redact([]byte(line), fs))
	if out != "x=[REDACTED:github-token]" {
		t.Errorf("Redact = %q, want one span over the whole tail", out)
	}
	for _, secret := range []string{candidate, fakeAWS, "hJ5k", fakeSlack} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted line still holds %q: %s", secret, out)
		}
	}

	// The same layout inside a JSON line must stay valid JSON.
	jsonLine := `{"d":"` + line + `"}`
	if !json.Valid([]byte(jsonLine)) {
		t.Fatal("fixture is not valid JSON")
	}
	jfs := FindLine([]byte(jsonLine))
	if len(jfs) != 1 || jfs[0].End != len(jsonLine)-2 {
		t.Fatalf("JSON findings = %+v, want the merged span covering the string value", jfs)
	}
	jout := Redact([]byte(jsonLine), jfs)
	if !json.Valid(jout) {
		t.Errorf("redacted JSON is invalid: %s", jout)
	}
	if string(jout) != `{"d":"x=[REDACTED:github-token]"}` {
		t.Errorf("redacted JSON = %s", jout)
	}

	p := writeLog(t, filepath.Join(t.TempDir(), "log.jsonl"), jsonLine+"\n")
	if n, err := RedactFile(t.Context(), p); err != nil || n != 1 {
		t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != `{"d":"x=[REDACTED:github-token]"}`+"\n" {
		t.Errorf("redacted file = %q", got)
	}
	if n, err := RedactFile(t.Context(), p); err != nil || n != 0 {
		t.Fatalf("second RedactFile = %d, %v; want 0, nil", n, err)
	}
}

func TestCombineOverlapCoverage(t *testing.T) {
	aws, gh := &rules[0], &rules[1]
	plain := func(r *Rule, s, e int) Finding { return Finding{Rule: r, Value: "plain", Start: s, End: e} }
	enc := func(s, e int) Finding { return Finding{Rule: gh, Value: "decoded", Start: s, End: e} }
	tests := []struct {
		name       string
		plain, enc []Finding
		start, end int
	}{
		{"candidate fully inside plain", []Finding{plain(aws, 0, 40)}, []Finding{enc(10, 20)}, 0, 40},
		{"plain spans two candidates", []Finding{plain(aws, 5, 35)}, []Finding{enc(0, 20), enc(20, 40)}, 0, 40},
		{"transitive overlap extends to last plain", []Finding{plain(aws, 0, 10), plain(aws, 12, 30)}, []Finding{enc(5, 20)}, 0, 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := combine(tt.plain, tt.enc)
			if len(got) != 1 {
				t.Fatalf("combine = %+v, want one span", got)
			}
			if got[0].Start != tt.start || got[0].End != tt.end {
				t.Fatalf("span = [%d:%d], want [%d:%d]", got[0].Start, got[0].End, tt.start, tt.end)
			}
		})
	}
	// An adjacent candidate stays separate, and a later independent candidate
	// stays separate too.
	got := combine([]Finding{plain(aws, 0, 10)}, []Finding{enc(10, 30), enc(50, 70)})
	if len(got) != 3 || got[0].End != 10 || got[1].Start != 10 || got[2].Start != 50 {
		t.Fatalf("adjacent and independent findings = %+v, want three spans", got)
	}
}
