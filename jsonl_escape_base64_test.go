package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// jSONLBase64Fixtures builds the four encoded forms of one synthetic AWS key.
// The payload starts with alphaMarker, so the standard forms hold '+' and the
// URL-safe forms hold '-'. The checks fail if a padded form has no padding or
// an unpadded form has padding.
func jSONLBase64Fixtures(t *testing.T) []struct {
	name, enc string
	padded    bool
} {
	t.Helper()
	payload := alphaMarker + "id=" + fakeAWS
	stdPadded := b64Std(payload)
	stdRaw := b64StdRaw(payload)
	urlPadded := b64URL(payload)
	urlRaw := b64URLRaw(payload)
	switch {
	case !strings.HasSuffix(stdPadded, "=") || !strings.Contains(stdPadded, "+") || strings.ContainsAny(stdPadded, "-_"):
		t.Fatalf("standard padded fixture is wrong: %q", stdPadded)
	case strings.Contains(stdRaw, "=") || !strings.Contains(stdRaw, "+") || strings.ContainsAny(stdRaw, "-_"):
		t.Fatalf("standard unpadded fixture is wrong: %q", stdRaw)
	case !strings.HasSuffix(urlPadded, "=") || !strings.Contains(urlPadded, "-") || strings.ContainsAny(urlPadded, "+/"):
		t.Fatalf("URL-safe padded fixture is wrong: %q", urlPadded)
	case strings.ContainsAny(urlRaw, "+/=") || !strings.Contains(urlRaw, "-"):
		t.Fatalf("URL-safe unpadded fixture is wrong: %q", urlRaw)
	}
	return []struct {
		name, enc string
		padded    bool
	}{
		{"standard padded", stdPadded, true},
		{"standard unpadded", stdRaw, false},
		{"url-safe padded", urlPadded, true},
		{"url-safe unpadded", urlRaw, false},
	}
}

// TestFindLineJSONLEscapedBase64 covers a base64 secret that sits directly
// after a JSON escape sequence. On disk the escape is a backslash and a letter,
// and that letter (n, t or r) is itself a base64 character. The finding must
// hold the encoded string only: the escape bytes are not part of the span.
func TestFindLineJSONLEscapedBase64(t *testing.T) {
	variants := jSONLBase64Fixtures(t)
	escapes := []struct {
		name string
		json string // the two-character JSON escape, as written on disk
	}{
		{"escaped newline before", `\n`},
		{"escaped tab before", `\t`},
		{"escaped CRLF before", `\r\n`},
	}
	for _, e := range escapes {
		for _, v := range variants {
			t.Run(e.name+"/"+v.name, func(t *testing.T) {
				prefix := `{"msg":"first` + e.json
				suffix := `"}`
				line := prefix + v.enc + suffix
				if !json.Valid([]byte(line)) {
					t.Fatalf("fixture is not valid JSON: %q", line)
				}
				if strings.Count(v.enc, "=") > 0 != v.padded {
					t.Fatalf("fixture padding mismatch: %q", v.enc)
				}
				fs := FindLine([]byte(line))
				if len(fs) != 1 {
					t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
				}
				f := fs[0]
				if f.Rule.ID != "aws-access-key" || f.Value != fakeAWS {
					t.Fatalf("got %s %q, want aws-access-key %q", f.Rule.ID, f.Value, fakeAWS)
				}
				wantStart := len(prefix)
				if f.Start != wantStart || f.End != wantStart+len(v.enc) {
					t.Fatalf("offsets = [%d:%d], want [%d:%d] (escape stays outside the span)",
						f.Start, f.End, wantStart, wantStart+len(v.enc))
				}
				if span := line[f.Start:f.End]; span != v.enc {
					t.Fatalf("span = %q, want the encoded string only %q", span, v.enc)
				}
			})
		}
	}

	// An escaped newline after the encoded token must not move the span either.
	for _, v := range variants {
		t.Run("escaped newline after/"+v.name, func(t *testing.T) {
			prefix := `{"msg":"`
			suffix := `\nline2"}`
			line := prefix + v.enc + suffix
			if !json.Valid([]byte(line)) {
				t.Fatalf("fixture is not valid JSON: %q", line)
			}
			if strings.Count(v.enc, "=") > 0 != v.padded {
				t.Fatalf("fixture padding mismatch: %q", v.enc)
			}
			fs := FindLine([]byte(line))
			if len(fs) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
			}
			f := fs[0]
			if f.Rule.ID != "aws-access-key" || f.Value != fakeAWS {
				t.Fatalf("got %s %q, want aws-access-key %q", f.Rule.ID, f.Value, fakeAWS)
			}
			wantStart := len(prefix)
			if f.Start != wantStart || f.End != wantStart+len(v.enc) {
				t.Fatalf("offsets = [%d:%d], want [%d:%d]", f.Start, f.End, wantStart, wantStart+len(v.enc))
			}
			if span := line[f.Start:f.End]; span != v.enc {
				t.Fatalf("span = %q, want the encoded string only %q", span, v.enc)
			}
		})
	}
}

// TestFixWorkflowJSONLBase64AfterEscape runs the fix command on a JSONL file
// whose base64 secret follows an escaped newline. The secret must go, the JSON
// escapes around it must stay, the line must remain valid JSON, and unrelated
// text must not change.
func TestFixWorkflowJSONLBase64AfterEscape(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	if !strings.HasSuffix(enc, "=") {
		t.Fatalf("fixture has no padding: %q", enc)
	}
	before := `{"ctx":"run\n` + enc + `\ndone","keep":"plain\ttext","n":1}`
	if !json.Valid([]byte(before)) {
		t.Fatalf("fixture is not valid JSON: %q", before)
	}
	home := t.TempDir()
	dir := filepath.Join(home, "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "escaped.jsonl")
	if err := os.WriteFile(p, []byte(before+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := runFixTo(home, []string{dir}, false, true, true, false, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("fix exit = %d, want 0 (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Redacted 1 occurrence(s)") {
		t.Errorf("fix output = %q, want 1 redacted occurrence", out.String())
	}

	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ctx":"run\n[REDACTED:aws-access-key]\ndone","keep":"plain\ttext","n":1}` + "\n"
	if string(got) != want {
		t.Fatalf("file after fix = %q, want %q", got, want)
	}
	line := strings.TrimSuffix(string(got), "\n")
	if !json.Valid([]byte(line)) {
		t.Errorf("file after fix is not valid JSON: %s", line)
	}
	if strings.Contains(string(got), enc) || strings.Contains(string(got), fakeAWS) {
		t.Errorf("file still holds the encoded secret or its decoded value: %s", got)
	}
	for _, esc := range []string{`\n`, `\t`} {
		if strings.Count(string(got), esc) != strings.Count(before, esc) {
			t.Errorf("escape %s count changed: got %d, want %d", esc, strings.Count(string(got), esc), strings.Count(before, esc))
		}
	}
	if !strings.Contains(line, `"ctx":"run\n`) || !strings.Contains(line, `\ndone"`) {
		t.Errorf("escaped newlines around the redaction are lost: %s", line)
	}
	if !strings.Contains(line, `"keep":"plain\ttext","n":1`) {
		t.Errorf("unrelated content changed: %s", line)
	}

	// A second fix finds nothing and changes no byte.
	out.Reset()
	code = runFixTo(home, []string{dir}, false, true, true, false, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Nothing to redact.") {
		t.Fatalf("second fix exit = %d, output %q; want 0 and Nothing to redact", code, out.String())
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(after, got) {
		t.Errorf("second fix changed the file: %q", after)
	}
}
