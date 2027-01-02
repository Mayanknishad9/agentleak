package main

import (
	"bufio"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func FuzzRedactRecords(f *testing.F) {
	f.Add("", "", uint8(0))
	f.Add("before\n", "after\n", uint8(1))
	f.Add("héllo\r\n", "\t雪\r\n", uint8(2))
	f.Add("\"quoted\"\\n", "\\tail", uint8(3))

	f.Fuzz(func(t *testing.T, prefix, suffix string, mode uint8) {
		prefix, suffix = fuzzLogText(prefix), fuzzLogText(suffix)
		const githubMarker = "[REDACTED:github-token]"

		// A wrap always splits before the first fragment can match on its own.
		split := len("ghp_") + int(mode>>2)%36
		jsonRecord, _ := json.Marshal([3]string{prefix, fakeGitHub[:split] + "\n" + fakeGitHub[split:], suffix})
		wantJSON, _ := json.Marshal([3]string{prefix, githubMarker, suffix})

		plain, wantPlain, wantValue := fakeGitHub, githubMarker, fakeGitHub
		switch mode & 3 {
		case 1:
			plain = fakeGitHub[:split] + "\n" + fakeGitHub[split:]
		case 2:
			plain = fakeGitHub[:split] + "\r\n" + fakeGitHub[split:]
		case 3:
			// The PyPI match across the first boundary covers the prefix
			// of a GitHub match across the second boundary.
			body := []byte(rep("Zz9_", 30))
			copy(body[99:], "gh"+"s_")
			wantValue = "pypi-" + string(body[:114])
			remaining := rep("Q7w6", 7)
			plain = wantValue[:104] + "\n" + wantValue[104:] + "\n" + remaining
			wantPlain = "[REDACTED:pypi-token]\n" + remaining
		}

		before, after := "", ""
		if prefix != "" {
			before = prefix + " | "
		}
		if suffix != "" {
			after = " | " + suffix
		}
		input := string(jsonRecord) + "\n" + before + plain + after
		want := string(wantJSON) + "\n" + before + wantPlain + after

		gotValues := scanFuzzLog(t, input)
		var redacted strings.Builder
		count, err := redactRecords(t.Context(), bufio.NewReader(strings.NewReader(input)), &redacted)
		if err != nil {
			t.Fatal(err)
		}
		if count != len(gotValues) {
			t.Errorf("redaction count = %d, scan count = %d", count, len(gotValues))
		}
		if wantValues := []string{fakeGitHub, wantValue}; !slices.Equal(gotValues, wantValues) {
			t.Errorf("initial scan = %q, want %q", gotValues, wantValues)
		}
		if firstLine, _, _ := strings.Cut(redacted.String(), "\n"); !json.Valid([]byte(firstLine)) {
			t.Errorf("redaction broke the JSON record: %q", firstLine)
		}
		if got := redacted.String(); got != want {
			t.Errorf("redacted text = %q, want %q", got, want)
		}
		if remaining := scanFuzzLog(t, redacted.String()); len(remaining) != 0 {
			t.Errorf("second scan still found %q", remaining)
		}
	})
}

func scanFuzzLog(t *testing.T, text string) []string {
	t.Helper()
	var values []string
	err := scanReader("fuzz.log", bufio.NewReader(strings.NewReader(text)), func(f Finding) {
		values = append(values, f.Value)
	})
	if err != nil {
		t.Fatal(err)
	}
	return values
}

// Keep generated records below the wrapped-token size limit and avoid NULs,
// which scanReader treats as binary. Normalize ASCII letters and digits so
// surrounding text cannot generate additional credentials outside the fixture.
func fuzzLogText(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r):
			return ' '
		case r >= 'a' && r <= 'z':
			return 'a'
		case r >= 'A' && r <= 'Z':
			return 'Z'
		case r >= '0' && r <= '9':
			return '0'
		default:
			return r
		}
	}, text[:min(len(text), 1024)])
}
