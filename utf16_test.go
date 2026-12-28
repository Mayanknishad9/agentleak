package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// utf16Orders are the byte orders that a byte order mark can announce.
var utf16Orders = map[string]binary.AppendByteOrder{"LE": binary.LittleEndian, "BE": binary.BigEndian}

// toUTF16 encodes text without a byte order mark.
func toUTF16(order binary.AppendByteOrder, text string) string {
	var b []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		b = order.AppendUint16(b, unit)
	}
	return string(b)
}

const mark = "\uFEFF"

// secretsIn returns every value that ScanFile finds.
func secretsIn(t *testing.T, path string) (got []string) {
	t.Helper()
	if err := ScanFile(path, func(f Finding) { got = append(got, f.Value) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestUTF16ScanAndFix(t *testing.T) {
	key := "-----BEGIN " + "RSA PRIVATE KEY-----\r\n" + strings.Repeat("q8Zz", 16) + "\r\n-----END RSA PRIVATE KEY-----"
	// Mixed line endings, an emoji (two UTF-16 units), a mark inside the text, no final newline.
	before := mark + "नमस्ते 🔑\r\nTOKEN=" + fakeToken() + " 🙂\n" + key + "\r\n" + mark + "last " + fakeToken()
	after := mark + "नमस्ते 🔑\r\nTOKEN=[REDACTED:github-token] 🙂\n[REDACTED:private-key]\r\n" + mark + "last [REDACTED:github-token]"
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), toUTF16(order, before))
			if got := secretsIn(t, p); len(got) != 3 || got[0] != fakeToken() {
				t.Fatalf("found %d secrets, want 3", len(got))
			}
			if n, err := RedactFile(p); n != 3 || err != nil {
				t.Fatalf("RedactFile = %d, %v; want 3, nil", n, err)
			}
			if got, _ := os.ReadFile(p); string(got) != toUTF16(order, after) {
				t.Errorf("got %q", got)
			}
			if got := secretsIn(t, p); len(got) != 0 {
				t.Errorf("%d secrets are left", len(got))
			}
		})
	}
}

// A character can lie across the edge of a read buffer.
func TestUTF16LongLine(t *testing.T) {
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			long := "x" + strings.Repeat("🔑न", 200_000) + "\n"
			p := writeLog(t, filepath.Join(t.TempDir(), "log"), toUTF16(order, mark+long+fakeToken()+"\n"))
			if n, err := RedactFile(p); n != 1 || err != nil {
				t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
			}
			if got, _ := os.ReadFile(p); string(got) != toUTF16(order, mark+long+"[REDACTED:github-token]\n") {
				t.Error("the text around the secret changed")
			}
		})
	}
}

func TestInvalidUTF16IsScannedNotRedacted(t *testing.T) {
	for name, order := range utf16Orders {
		valid := toUTF16(order, mark+"TOKEN="+fakeToken()+"\n")
		unit := func(u uint16) string { return string(order.AppendUint16(nil, u)) }
		for what, body := range map[string]string{
			"odd last byte":       valid + "x",
			"high surrogate":      valid + unit(0xD83D) + toUTF16(order, "\n"),
			"low surrogate":       valid + unit(0xDE42) + toUTF16(order, "\n"),
			"high surrogate last": valid + unit(0xD83D),
		} {
			t.Run(name+" "+what, func(t *testing.T) {
				p := writeLog(t, filepath.Join(t.TempDir(), "log"), body)
				if got := secretsIn(t, p); !slices.Equal(got, []string{fakeToken()}) {
					t.Errorf("found %d secrets, want 1", len(got))
				}
				if n, err := RedactFile(p); n != 0 || !errors.Is(err, errInvalidUTF16) {
					t.Errorf("RedactFile = %d, %v, want errInvalidUTF16", n, err)
				}
				if got, _ := os.ReadFile(p); string(got) != body {
					t.Error("the file changed")
				}
				if left, _ := os.ReadDir(filepath.Dir(p)); len(left) != 1 {
					t.Errorf("a temporary file is left: %v", left)
				}
			})
		}
	}
}

func TestBinaryFilesAreStillSkipped(t *testing.T) {
	le := toUTF16(binary.LittleEndian, fakeToken())
	var utf32 strings.Builder
	for _, r := range mark + fakeToken() {
		utf32.Write(binary.LittleEndian.AppendUint32(nil, uint32(r)))
	}
	for name, body := range map[string]string{
		"image":                    "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + fakeToken(),
		"UTF-16 without a mark":    le,
		"binary that starts FF FE": "\xff\xfe\x00\x00\x01\x02" + le,
		"UTF-32":                   utf32.String(),
	} {
		t.Run(name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "file"), body)
			if got := secretsIn(t, p); len(got) != 0 {
				t.Errorf("found %d secrets, want 0", len(got))
			}
			if n, err := RedactFile(p); n != 0 || err != nil {
				t.Errorf("RedactFile = %d, %v; want 0, nil", n, err)
			}
			if got, _ := os.ReadFile(p); string(got) != body {
				t.Error("the file changed")
			}
		})
	}
}

// A fixed-prefix token split by a line wrap is found and redacted in UTF-16 logs.
func TestUTF16WrappedToken(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeToken()[:gh+18], fakeToken()[gh+18:]
	cases := map[string]struct{ body, want string }{
		"LF": {
			"héllo 🔑\r\nTOKEN=" + first + "\n" + second + "\r\nafter\n",
			"héllo 🔑\r\nTOKEN=[REDACTED:github-token]\r\nafter\n",
		},
		"CRLF": {
			"héllo 🔑\r\nTOKEN=" + first + "\r\n" + second + "\r\nafter\r\n",
			"héllo 🔑\r\nTOKEN=[REDACTED:github-token]\r\nafter\r\n",
		},
		"JSON escaped newline": {
			`{"t":"` + first + `\n` + second + `","ok":true}` + "\r\n",
			`{"t":"[REDACTED:github-token]","ok":true}` + "\r\n",
		},
	}
	for name, tc := range cases {
		for orderName, order := range utf16Orders {
			t.Run(name+"/"+orderName, func(t *testing.T) {
				p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), toUTF16(order, mark+tc.body))
				if got := secretsIn(t, p); !slices.Equal(got, []string{fakeToken()}) {
					t.Fatalf("found %d secrets, want the wrapped token", len(got))
				}
				if n, err := RedactFile(p); n != 1 || err != nil {
					t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
				}
				if got, _ := os.ReadFile(p); string(got) != toUTF16(order, mark+tc.want) {
					t.Errorf("got %q, want %q", got, toUTF16(order, mark+tc.want))
				}
				if got := secretsIn(t, p); len(got) != 0 {
					t.Errorf("%d secrets are left", len(got))
				}
			})
		}
	}
}

// The hook finds a wrapped token appended later in a UTF-16 log, keeps original
// byte offsets, and warns once per secret.
func TestHookWrappedUTF16(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeToken()[:gh+18], fakeToken()[gh+18:]
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			dir, stateDir := t.TempDir(), t.TempDir()
			log := filepath.Join(dir, "session.jsonl")
			statePath := filepath.Join(stateDir, fingerprint([]byte(log))+".json")
			appendText := func(text string) {
				t.Helper()
				f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if _, err := f.WriteString(toUTF16(order, text)); err != nil {
					t.Fatal(err)
				}
			}
			run := func() (string, int64) {
				t.Helper()
				in, _ := json.Marshal(map[string]string{"hook_event_name": "Stop", "transcript_path": log})
				var out bytes.Buffer
				if code := runHook(bytes.NewReader(in), &out, stateDir); code != 0 {
					t.Fatalf("exit code %d", code)
				}
				var st hookState
				b, err := os.ReadFile(statePath)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(b, &st); err != nil {
					t.Fatal(err)
				}
				if out.Len() == 0 {
					return "", st.Offsets[log]
				}
				var msg map[string]string
				if err := json.Unmarshal(out.Bytes(), &msg); err != nil {
					t.Fatalf("output is not JSON: %v", err)
				}
				return msg["systemMessage"], st.Offsets[log]
			}

			// First line is complete and held back; second line has only the first half.
			appendText(mark + "before\r\nTOKEN=" + first + "\r\n")
			line3 := 2 + 2*(len("before\r\n")+len("TOKEN=")+len(first)+len("\r\n"))
			want := int64(2 + 2*len("before\r\n"))
			msg, off := run()
			if msg != "" {
				t.Errorf("partial warning = %q, want none", msg)
			}
			if off != want {
				t.Errorf("partial offset = %d, want %d", off, want)
			}

			// The second half completes the wrap across the CRLF boundary.
			appendText(second + "\r\n")
			msg, off = run()
			if !strings.Contains(msg, Mask(fakeToken())) {
				t.Errorf("completed warning = %q, want the masked token", msg)
			}
			if off != int64(line3) {
				t.Errorf("completed offset = %d, want %d", off, line3)
			}

			// A repeated run and a later clean append must not warn again.
			if msg, _ = run(); msg != "" {
				t.Errorf("repeat warning = %q, want none", msg)
			}
			appendText("tail\r\n")
			msg, off = run()
			if msg != "" {
				t.Errorf("after append warning = %q, want none", msg)
			}
			if want := int64(line3 + 2*(len(second)+len("\r\n"))); off != want {
				t.Errorf("offset after append = %d, want %d", off, want)
			}
		})
	}
}

// The hook reads only what is new, from a saved position in bytes.
func TestHookScansUTF16FromOffset(t *testing.T) {
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "log")
			var body string
			var offset int64
			add := func(text string, want int, wantOffset int) {
				t.Helper()
				body += toUTF16(order, text)
				writeLog(t, p, body)
				found := 0
				next, err := scanFrom(p, offset, func(Finding) { found++ })
				if err != nil || found != want || next != int64(wantOffset) {
					t.Errorf("scanFrom(%d) found %d, next %d, %v; want %d, %d", offset, found, next, err, want, wantOffset)
				}
				offset = next
			}
			add(mark, 0, 2)
			// The last record is held back so a later append can complete a wrap.
			add("नमस्ते 🔑 "+fakeToken()+"\n", 1, 2)
			end := len(body)
			// The held record is scanned again; the incomplete record keeps both.
			add("half "+fakeToken()[:8], 1, 2)
			// Both records are scanned again; the offset now holds the second line.
			add(fakeToken()[8:]+"\n", 2, end)

			// A shorter position that is not on a character: the file was rewritten.
			offset = 5
			add("", 2, end)
		})
	}
}
