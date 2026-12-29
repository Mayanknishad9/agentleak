package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// hookBase64Harness runs Stop hooks over one transcript log and reads state.
type hookBase64Harness struct {
	t        *testing.T
	log      string
	stateDir string
	state    string
}

func newHookBase64Harness(t *testing.T, name string) *hookBase64Harness {
	t.Helper()
	dir, stateDir := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, name)
	return &hookBase64Harness{t: t, log: log, stateDir: stateDir, state: filepath.Join(stateDir, fingerprint([]byte(log))+".json")}
}

func (h *hookBase64Harness) appendRaw(data string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.log), 0o755); err != nil {
		h.t.Fatal(err)
	}
	f, err := os.OpenFile(h.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		h.t.Fatal(err)
	}
}

func (h *hookBase64Harness) appendText(data string) { h.appendRaw(data) }

func (h *hookBase64Harness) appendUTF16(order interface{ AppendUint16([]byte, uint16) []byte }, data string) {
	h.t.Helper()
	var b []byte
	for _, u := range utf16.Encode([]rune(data)) {
		b = order.AppendUint16(b, u)
	}
	h.appendRaw(string(b))
}

// run does one Stop hook run and returns the message and the saved offset.
func (h *hookBase64Harness) run() (string, int64) {
	h.t.Helper()
	in, _ := json.Marshal(map[string]string{"hook_event_name": "Stop", "transcript_path": h.log})
	var out bytes.Buffer
	if code := runHook(bytes.NewReader(in), &out, h.stateDir); code != 0 {
		h.t.Fatalf("exit code %d", code)
	}
	var st hookState
	b, err := os.ReadFile(h.state)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		h.t.Fatal(err)
	}
	if bytes.Contains(b, []byte("xoxb-")) || bytes.Contains(b, []byte("AKIA")) || bytes.Contains(b, []byte("ghp_")) {
		h.t.Error("the hook state holds secret bytes")
	}
	if out.Len() == 0 {
		return "", st.Offsets[h.log]
	}
	var msg map[string]string
	if err := json.Unmarshal(out.Bytes(), &msg); err != nil {
		h.t.Fatalf("output is not JSON: %v", err)
	}
	return msg["systemMessage"], st.Offsets[h.log]
}

// scanValues calls scanFrom from offset and returns findings and the next offset.
func scanBase64Values(t *testing.T, path string, offset int64) ([]string, int64) {
	t.Helper()
	var vals []string
	next, err := scanFrom(path, offset, func(f Finding) { vals = append(vals, f.Value) })
	if err != nil {
		t.Fatal(err)
	}
	return vals, next
}

func TestHookBase64CompleteCandidate(t *testing.T) {
	h := newHookBase64Harness(t, "session.jsonl")
	enc := b64Std("id=" + fakeAWS)
	h.appendText(`{"d":"` + enc + `"}` + "\n")
	msg, _ := h.run()
	if !strings.Contains(msg, Mask(fakeAWS)) {
		t.Fatalf("first warning = %q, want the masked AWS key", msg)
	}
	if strings.Contains(msg, enc) || strings.Contains(msg, fakeAWS) {
		t.Fatalf("warning shows raw bytes: %q", msg)
	}
	if msg, _ := h.run(); msg != "" {
		t.Errorf("second warning = %q, want none", msg)
	}
}

func TestHookBase64SplitAcrossAppends(t *testing.T) {
	h := newHookBase64Harness(t, "session.jsonl")
	enc := b64Std("token=" + fakeGitHub)
	// 16 encoded characters decode to 12 bytes, below minDecodedSize, so no
	// secret can be reported before the candidate is complete.
	cut := 16
	h.appendText(`{"d":"` + enc[:cut])
	if msg, _ := h.run(); msg != "" {
		t.Fatalf("partial warning = %q, want none", msg)
	}
	// scanFrom reports the same as the hook: nothing yet, and it keeps the
	// incomplete record for the next run.
	vals, next := scanBase64Values(t, h.log, 0)
	if len(vals) != 0 || next != 0 {
		t.Fatalf("scanFrom on partial = %q, offset %d; want none, 0", vals, next)
	}
	h.appendText(enc[cut:] + `","ok":true}` + "\n")
	msg, _ := h.run()
	if !strings.Contains(msg, Mask(fakeGitHub)) {
		t.Fatalf("completed warning = %q, want the masked GitHub token", msg)
	}
	if msg, _ := h.run(); msg != "" {
		t.Errorf("repeated warning = %q, want none", msg)
	}
}

// A prefix of an unpadded candidate can itself be a valid encoding of a
// shorter token. The hook reports that prefix at once, then reports the full
// token when the rest arrives. This is the documented EOF trade-off.
func TestHookBase64DecodablePrefixAtEOF(t *testing.T) {
	h := newHookBase64Harness(t, "session.jsonl")
	enc := b64Std("token=" + fakeSlack + " tail")
	cut := 28 // decodes strictly to "token=xoxb-1234567890"
	prefix := enc[:cut]
	h.appendText(`{"d":"` + prefix)
	vals, next := scanBase64Values(t, h.log, 0)
	if len(vals) != 1 || vals[0] != minToken {
		t.Fatalf("scanFrom on prefix = %q, want the shorter token %q", vals, minToken)
	}
	if next != 0 {
		t.Errorf("scanFrom offset = %d, want 0 for an incomplete record", next)
	}
	msg, _ := h.run()
	if msg == "" {
		t.Fatal("prefix warning is empty; the current policy reports it at EOF")
	}
	if strings.Contains(msg, fakeSlack) || strings.Contains(msg, enc) {
		t.Fatalf("prefix warning shows raw bytes: %q", msg)
	}
	// Adding the rest creates a longer token with a new fingerprint: one more
	// warning, then none.
	h.appendText(enc[cut:] + `"}` + "\n")
	msg, _ = h.run()
	if !strings.Contains(msg, Mask(fakeSlack)) {
		t.Fatalf("completed warning = %q, want the masked full token", msg)
	}
	if msg, _ := h.run(); msg != "" {
		t.Errorf("repeat warning = %q, want none", msg)
	}
}

func TestHookBase64PaddingAndDelimiters(t *testing.T) {
	t.Run("padding completes without duplicate", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc := b64Std("id=" + fakeAWS) // ends in one '='
		if !strings.HasSuffix(enc, "=") || strings.HasSuffix(enc, "==") {
			t.Fatalf("fixture has no single padding: %q", enc)
		}
		core := enc[:len(enc)-1]
		h.appendText(`{"d":"` + core) // incomplete record, unpadded candidate
		if msg, _ := h.run(); !strings.Contains(msg, Mask(fakeAWS)) {
			t.Fatalf("unpadded warning = %q, want the masked AWS key", msg)
		}
		h.appendText("=" + `","ok":true}` + "\n")
		if msg, _ := h.run(); msg != "" {
			t.Errorf("after padding warning = %q, want none for the same secret", msg)
		}
	})
	t.Run("one half of padding waits", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc := b64Std("id=" + fakeAWS + "-a") // ends in "=="
		if !strings.HasSuffix(enc, "==") {
			t.Fatalf("fixture has no double padding: %q", enc)
		}
		core := enc[:len(enc)-2]
		h.appendText(`{"d":"` + core + "=") // one '=' cannot pad this run
		if msg, _ := h.run(); msg != "" {
			t.Fatalf("one padding warning = %q, want none", msg)
		}
		h.appendText("=" + `"}` + "\n")
		if msg, _ := h.run(); !strings.Contains(msg, Mask(fakeAWS)) {
			t.Fatalf("completed padding warning = %q, want the masked AWS key", msg)
		}
	})
	t.Run("delimiter completes candidate", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc := b64Std("token=" + fakeGitHub)
		h.appendText(`{"d":"` + enc[:len(enc)-1])
		if msg, _ := h.run(); msg != "" {
			t.Fatalf("partial warning = %q, want none", msg)
		}
		h.appendText(enc[len(enc)-1:] + `","ok":true}` + "\n")
		if msg, _ := h.run(); !strings.Contains(msg, Mask(fakeGitHub)) {
			t.Fatalf("delimiter warning = %q, want the masked GitHub token", msg)
		}
		if msg, _ := h.run(); msg != "" {
			t.Errorf("repeat warning = %q, want none", msg)
		}
	})
	t.Run("unpadded candidate completed by newline", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc := b64StdRaw("token=" + fakeStripe)
		line := `{"d":"` + enc + `"}`
		h.appendText(line)
		if msg, _ := h.run(); !strings.Contains(msg, Mask(fakeStripe)) {
			t.Fatalf("newline pending warning = %q, want the masked Stripe key", msg)
		}
		h.appendText("\n")
		if msg, _ := h.run(); msg != "" {
			t.Errorf("after newline warning = %q, want none", msg)
		}
	})
	t.Run("valid candidate at EOF without newline", func(t *testing.T) {
		h := newHookBase64Harness(t, filepath.Join("session", "tool-results", "out.txt"))
		enc := b64StdRaw("token=" + fakeSlack)
		h.appendText("x=" + enc)
		if msg, _ := h.run(); !strings.Contains(msg, Mask(fakeSlack)) {
			t.Fatalf("EOF warning = %q, want the masked Slack token", msg)
		}
		if msg, _ := h.run(); msg != "" {
			t.Errorf("EOF repeat warning = %q, want none", msg)
		}
	})
}

func TestHookBase64Fingerprints(t *testing.T) {
	t.Run("plain and encoded copy of one token", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc := b64Std("token=" + fakeSlack)
		h.appendText(`{"p":"` + fakeSlack + `","e":"` + enc + `"}` + "\n")
		msg, _ := h.run()
		if !strings.Contains(msg, "1 secret(s)") || !strings.Contains(msg, Mask(fakeSlack)) {
			t.Fatalf("warning = %q, want one secret", msg)
		}
		if msg, _ := h.run(); msg != "" {
			t.Errorf("repeat warning = %q, want none", msg)
		}
	})
	t.Run("two encodings of one token", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		padded := b64Std("id=" + fakeAWS)
		raw := b64StdRaw("id=" + fakeAWS)
		if padded == raw {
			t.Fatal("fixtures are the same encoding")
		}
		h.appendText(`{"a":"` + padded + `","b":"` + raw + `"}` + "\n")
		msg, _ := h.run()
		if !strings.Contains(msg, "1 secret(s)") || !strings.Contains(msg, Mask(fakeAWS)) {
			t.Fatalf("warning = %q, want one secret for the same decoded value", msg)
		}
	})
	t.Run("two distinct encoded credentials", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		h.appendText(`{"a":"` + b64Std("id="+fakeAWS) + `","b":"` + b64Std("token="+fakeGitHub) + `"}` + "\n")
		msg, _ := h.run()
		if !strings.Contains(msg, "2 secret(s)") || !strings.Contains(msg, Mask(fakeAWS)) || !strings.Contains(msg, Mask(fakeGitHub)) {
			t.Fatalf("warning = %q, want two secrets", msg)
		}
	})
	t.Run("multiple occurrences of one credential", func(t *testing.T) {
		h := newHookBase64Harness(t, "session.jsonl")
		enc1 := b64Std("id=" + fakeAWS)
		enc2 := b64URL(alphaMarker + "id=" + fakeAWS)
		if enc1 == enc2 {
			t.Fatal("fixtures are the same encoding")
		}
		h.appendText(`{"a":"` + enc1 + `","b":"` + enc2 + `"}` + "\n")
		msg, _ := h.run()
		if !strings.Contains(msg, "1 secret(s)") {
			t.Fatalf("warning = %q, want one secret for repeated occurrences", msg)
		}
		if msg, _ := h.run(); msg != "" {
			t.Errorf("repeat warning = %q, want none", msg)
		}
	})
}

func TestHookBase64UTF16(t *testing.T) {
	for name, order := range utf16Orders {
		t.Run(name, func(t *testing.T) {
			h := newHookBase64Harness(t, "session.jsonl")
			enc := b64Std("token=" + fakeGitHub)
			cut := 16 // below minDecodedSize: no finding until complete
			line1 := "before\r\n"
			h.appendUTF16(order, mark+line1+`{"d":"`+enc[:cut])
			if msg, off := h.run(); msg != "" || off != 2 {
				t.Fatalf("partial: message %q, offset %d; want none, 2", msg, off)
			}
			h.appendUTF16(order, enc[cut:]+`"}`+"\r\n")
			wantOff := int64(2 + 2*len(line1))
			msg, off := h.run()
			if !strings.Contains(msg, Mask(fakeGitHub)) {
				t.Fatalf("completed warning = %q, want the masked GitHub token", msg)
			}
			if off != wantOff {
				t.Errorf("offset = %d, want start of the second record %d", off, wantOff)
			}
			if msg, off := h.run(); msg != "" || off != wantOff {
				t.Errorf("repeat: message %q, offset %d; want none, %d", msg, off, wantOff)
			}
			raw, _ := os.ReadFile(h.log)
			var markBytes []byte
			markBytes = order.AppendUint16(markBytes, 0xFEFF)
			if !bytes.HasPrefix(raw, markBytes) {
				t.Errorf("BOM changed: file starts with % x", raw[:2])
			}
		})
	}
}
