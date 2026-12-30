package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// checkEncodedAWS asserts that line holds exactly one finding for the encoded
// synthetic AWS key, and that the span is the encoded string only.
func checkEncodedAWS(t *testing.T, line, enc string) Finding {
	t.Helper()
	fs := FindLine([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("FindLine(%q) = %d findings, want 1: %+v", line, len(fs), fs)
	}
	f := fs[0]
	if f.Rule.ID != "aws-access-key" || f.Value != fakeAWS {
		t.Fatalf("got %s %q, want aws-access-key %q", f.Rule.ID, f.Value, fakeAWS)
	}
	want := strings.Index(line, enc)
	if want < 0 || f.Start != want || f.End != want+len(enc) {
		t.Fatalf("offsets = [%d:%d], want [%d:%d]", f.Start, f.End, want, want+len(enc))
	}
	if span := line[f.Start:f.End]; span != enc {
		t.Fatalf("span = %q, want the encoded string only %q", span, enc)
	}
	return f
}

// TestNonJSONBackslashBeforeBase64 guards plain text and YAML. In non-JSON
// data a backslash is a plain separator, so it must never consume the first
// byte of the base64 candidate after it.
func TestNonJSONBackslashBeforeBase64(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	tests := []struct{ name, prefix, suffix string }{
		{"plain text backslash", "log:\\", ""},
		{"windows path", "C:\\logs\\", ""},
		{"yaml backslash value", "key: \\", "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := tt.prefix + enc + tt.suffix
			if json.Valid([]byte(line)) {
				t.Fatalf("fixture must not be valid JSON: %q", line)
			}
			checkEncodedAWS(t, line, enc)
		})
	}
}

// TestJSONEscapedBackslashBeforeBase64 covers literal backslashes in valid
// JSON. A pair of backslashes is one literal backslash, not an escape that
// belongs to the candidate, so the candidate must keep its first byte.
func TestJSONEscapedBackslashBeforeBase64(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	for _, n := range []int{2, 4} {
		slashes := strings.Repeat(`\`, n)
		line := `{"path":"C:` + slashes + enc + `"}`
		if !json.Valid([]byte(line)) {
			t.Fatalf("fixture is not valid JSON: %q", line)
		}
		fs := FindLine([]byte(line))
		checkEncodedAWS(t, line, enc)
		out := string(Redact([]byte(line), fs))
		want := `{"path":"C:` + slashes + `[REDACTED:aws-access-key]"}`
		if out != want {
			t.Errorf("Redact = %q, want %q", out, want)
		}
		if !json.Valid([]byte(out)) {
			t.Errorf("redacted line is not valid JSON: %q", out)
		}
	}
}

// TestJSONMultipleEscapesBeforeBase64 covers several escaped whitespace
// sequences in a row before the candidate, and escapes after it.
func TestJSONMultipleEscapesBeforeBase64(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	line := `{"log":"one\n\t\r\n` + enc + `\tend","keep":"a\tb","n":1}`
	if !json.Valid([]byte(line)) {
		t.Fatalf("fixture is not valid JSON: %q", line)
	}
	fs := FindLine([]byte(line))
	checkEncodedAWS(t, line, enc)
	out := string(Redact([]byte(line), fs))
	want := `{"log":"one\n\t\r\n[REDACTED:aws-access-key]\tend","keep":"a\tb","n":1}`
	if out != want {
		t.Errorf("Redact = %q, want %q", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("redacted line is not valid JSON: %q", out)
	}
	for _, esc := range []string{`\n`, `\r`, `\t`} {
		if strings.Count(out, esc) != strings.Count(line, esc) {
			t.Errorf("escape %s count changed: got %d, want %d", esc, strings.Count(out, esc), strings.Count(line, esc))
		}
	}
}

// TestJSONUnicodeEscapeBeforeBase64 covers \uXXXX before the candidate. The
// 'u' and its four hex digits are base64 characters, so the whole escape is
// skipped and stays outside the span.
func TestJSONUnicodeEscapeBeforeBase64(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	line := `{"a":"\u0041` + enc + `"}`
	if !json.Valid([]byte(line)) {
		t.Fatalf("fixture is not valid JSON: %q", line)
	}
	fs := FindLine([]byte(line))
	checkEncodedAWS(t, line, enc)
	out := string(Redact([]byte(line), fs))
	want := `{"a":"\u0041[REDACTED:aws-access-key]"}`
	if out != want {
		t.Errorf("Redact = %q, want %q", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("redacted line is not valid JSON: %q", out)
	}
}

func TestJSONTrailingBackslash(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	t.Run("escaped backslash after candidate", func(t *testing.T) {
		line := `{"a":"` + enc + `\\"}`
		if !json.Valid([]byte(line)) {
			t.Fatalf("fixture is not valid JSON: %q", line)
		}
		fs := FindLine([]byte(line))
		checkEncodedAWS(t, line, enc)
		out := string(Redact([]byte(line), fs))
		want := `{"a":"[REDACTED:aws-access-key]\\"}`
		if out != want {
			t.Errorf("Redact = %q, want %q", out, want)
		}
		if !json.Valid([]byte(out)) {
			t.Errorf("redacted line is not valid JSON: %q", out)
		}
	})
	t.Run("non-json trailing backslash", func(t *testing.T) {
		line := enc + "\\"
		if json.Valid([]byte(line)) {
			t.Fatalf("fixture must not be valid JSON: %q", line)
		}
		checkEncodedAWS(t, line, enc)
	})
	t.Run("only a backslash", func(t *testing.T) {
		if got := FindLine([]byte(`\`)); len(got) != 0 {
			t.Fatalf("got %+v, want nothing", got)
		}
	})
}

// TestMalformedJSONEscapeNotTreatedAsBoundary proves that only valid JSON is
// corrected. A malformed record keeps the older behavior.
func TestMalformedJSONEscapeNotTreatedAsBoundary(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	tests := []struct{ name, line string }{
		{"unclosed record", `{"a":"x\n` + enc + `"`},
		{"invalid escape letter", `{"a":"\q` + enc + `"}`},
		{"truncated unicode escape", `{"a":"\u12` + enc + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if json.Valid([]byte(tt.line)) {
				t.Fatalf("fixture must not be valid JSON: %q", tt.line)
			}
			if got := FindLine([]byte(tt.line)); len(got) != 0 {
				t.Fatalf("got %+v, want nothing from an invalid JSON record", got)
			}
		})
	}
}

// TestBase64UnchangedWithoutEscapes checks that ordinary candidates keep the
// same finding and the same span in JSON, YAML and plain text.
func TestBase64UnchangedWithoutEscapes(t *testing.T) {
	enc := b64Std(alphaMarker + "id=" + fakeAWS)
	tests := []struct{ name, line string }{
		{"json string", `{"a":"` + enc + `"}`},
		{"assignment", "id=" + enc},
		{"yaml value", "key: " + enc + "\n"},
		{"plain text", "value " + enc + " end"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkEncodedAWS(t, tt.line, enc)
		})
	}
}
