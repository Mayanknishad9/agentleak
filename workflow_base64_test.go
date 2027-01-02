package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This file checks the base64 feature through the real scan and fix workflows,
// not only through FindLine. It uses the same entry points as the commands.

func workflowOtherGH() string { return "gh" + "p_" + rep("Z9y8", 9) }

// wfFinding is one finding a fixture should add.
type wfFinding struct{ rule, value string }

// wfFile is one fixture: its name, current body, the findings it should add and
// the body after a successful redaction. An empty fixed means "no change".
type wfFile struct {
	name  string
	body  string
	want  []wfFinding
	fixed string
}

// wfFixtures builds every supported encoding variant in one list. The bodies
// hold fake values only and live in a temporary folder.
func wfFixtures(t *testing.T) []wfFile {
	t.Helper()
	other := workflowOtherGH()
	stdPadded := b64Std(alphaMarker + "id=" + fakeAWS)
	stdRaw := b64StdRaw(alphaMarker + "token=" + fakeGitHub + "--")
	urlPadded := b64URL(alphaMarker + "id=" + fakeStripe)
	urlRaw := b64URLRaw(alphaMarker + "key=" + fakeSlack)
	switch {
	case !strings.HasSuffix(stdPadded, "=") || !strings.ContainsAny(stdPadded, "+/"):
		t.Fatalf("stdPadded is not padded standard base64: %q", stdPadded)
	case strings.Contains(stdRaw, "=") || !strings.Contains(stdRaw, "+"):
		t.Fatalf("stdRaw is not unpadded standard base64: %q", stdRaw)
	case !strings.HasSuffix(urlPadded, "=") || !strings.Contains(urlPadded, "-") || strings.ContainsAny(urlPadded, "+/"):
		t.Fatalf("urlPadded is not padded URL-safe base64: %q", urlPadded)
	case strings.ContainsAny(urlRaw, "+/=") || !strings.Contains(urlRaw, "-"):
		t.Fatalf("urlRaw is not unpadded URL-safe base64: %q", urlRaw)
	}

	utf16Body := func(order binary.AppendByteOrder) string {
		return toUTF16(order, mark+`{"t":"`+b64Std("id="+fakeAWS)+`"}`+"\r\n")
	}
	le, be := utf16Orders["LE"], utf16Orders["BE"]

	// Deterministic random bytes: a base64 value with no secret in it.
	rb := make([]byte, 700)
	rand.New(rand.NewSource(7)).Read(rb)

	// A run larger than the 64 KiB candidate limit, whose decoded text starts
	// with an AWS key. It must be skipped whole, never cut into a smaller run.
	oversized := b64Std("id=" + fakeAWS + strings.Repeat("-", 50000))
	if len(oversized) <= maxBase64Size {
		t.Fatalf("oversized fixture is only %d bytes", len(oversized))
	}

	aws := wfFinding{"aws-access-key", fakeAWS}
	gh := wfFinding{"github-token", fakeGitHub}
	otherGH := wfFinding{"github-token", other}
	stripe := wfFinding{"stripe-key", fakeStripe}
	slack := wfFinding{"slack-token", fakeSlack}
	openai := wfFinding{"openai-key", fakeOpenAI}
	anthropic := wfFinding{"anthropic-key", fakeAnthropic}

	return []wfFile{
		{name: "std_padded.jsonl", body: `{"a":"` + stdPadded + `"}` + "\n",
			want: []wfFinding{aws}, fixed: `{"a":"[REDACTED:aws-access-key]"}` + "\n"},
		{name: "std_raw.txt", body: "key: " + stdRaw + "\n",
			want: []wfFinding{gh}, fixed: "key: [REDACTED:github-token]\n"},
		{name: "url_padded.yaml", body: "data:\n  stripeKey: " + urlPadded + "\n",
			want: []wfFinding{stripe}, fixed: "data:\n  stripeKey: [REDACTED:stripe-key]\n"},
		{name: "url_raw.txt", body: "x=" + urlRaw + "\r\n",
			want: []wfFinding{slack}, fixed: "x=[REDACTED:slack-token]\r\n"},
		{name: "wrapped.txt", body: "old " + other[:24] + "\n" + other[24:] + " end\n",
			want: []wfFinding{otherGH}, fixed: "old [REDACTED:github-token] end\n"},
		{name: "both.jsonl", body: `{"p":"` + fakeOpenAI + `","e":"` + b64Std("key="+fakeOpenAI) + `"}` + "\n",
			want:  []wfFinding{openai, openai},
			fixed: `{"p":"[REDACTED:openai-key]","e":"[REDACTED:openai-key]"}` + "\n"},
		{name: "multi.jsonl", body: `{"a":"` + b64Std("id="+fakeAWS) + `","b":"` + b64Std("token="+other) + `"}` + "\n",
			want:  []wfFinding{aws, otherGH},
			fixed: `{"a":"[REDACTED:aws-access-key]","b":"[REDACTED:github-token]"}` + "\n"},
		{name: "one_candidate.jsonl", body: `{"c":"` + b64Std("id="+fakeAWS+" token="+fakeStripe+" end") + `"}` + "\n",
			want: []wfFinding{aws}, fixed: `{"c":"[REDACTED:aws-access-key]"}` + "\n"},
		{name: "k8s.yaml", body: "apiVersion: v1\nkind: Secret\ndata:\n  anthropic: " + b64Std("ANTHROPIC_API_KEY="+fakeAnthropic) + "\n",
			want:  []wfFinding{anthropic},
			fixed: "apiVersion: v1\nkind: Secret\ndata:\n  anthropic: [REDACTED:anthropic-key]\n"},
		{name: "basic.txt", body: "Authorization: Basic " + b64Std("user:"+fakeSlack+"\n") + "\n",
			want: []wfFinding{slack}, fixed: "Authorization: Basic [REDACTED:slack-token]\n"},
		{name: "utf16le.txt", body: utf16Body(le),
			want: []wfFinding{aws}, fixed: toUTF16(le, mark+`{"t":"[REDACTED:aws-access-key]"}`+"\r\n")},
		{name: "utf16be.txt", body: utf16Body(be),
			want: []wfFinding{aws}, fixed: toUTF16(be, mark+`{"t":"[REDACTED:aws-access-key]"}`+"\r\n")},
		{name: "plain.txt", body: "GITHUB_TOKEN=" + fakeGitHub + "\n",
			want: []wfFinding{gh}, fixed: "GITHUB_TOKEN=[REDACTED:github-token]\n"},
		{name: "clean.txt", body: "x=" + b64Std("hello world, this is not a secret") + "\n"},
		{name: "random.txt", body: "blob=" + b64Std(string(rb)) + "\n"},
		{name: "oversized.txt", body: "big=" + oversized + "\n"},
		{name: "nested.txt", body: "n=" + b64Std(b64Std("id="+fakeAWS)) + "\n"},
		{name: "binary.bin", body: string([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, 0x0a, 0, 0, 0, 0}) + b64Std("id="+fakeAWS)},
	}
}

// writeWorkflowFiles writes the fixtures under home/logs and returns the folder.
func writeWorkflowFiles(t *testing.T, home string, files []wfFile) string {
	t.Helper()
	dir := filepath.Join(home, "logs")
	for _, f := range files {
		writeLog(t, filepath.Join(dir, f.name), f.body)
	}
	return dir
}

func TestWorkflowScanBase64Fixtures(t *testing.T) {
	home := t.TempDir()
	files := wfFixtures(t)
	dir := writeWorkflowFiles(t, home, files)

	var out, errOut bytes.Buffer
	if code := runScanTo(home, []string{dir}, false, true, 0, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("scan exit = %d, want 1 for secrets (err=%q)", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("scan stderr = %q, want empty", errOut.String())
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("scan JSON is invalid: %v (%q)", err, out.String())
	}

	type expect struct {
		value string
		count int
		files map[string]bool
	}
	want := map[string]*expect{}
	for _, f := range files {
		for _, w := range f.want {
			key := w.rule + "/" + fingerprint([]byte(w.value))
			e := want[key]
			if e == nil {
				e = &expect{value: w.value, files: map[string]bool{}}
				want[key] = e
			}
			e.count++
			e.files[f.name] = true // Files holds each path once
		}
	}
	if len(leaks) != len(want) {
		t.Errorf("scan found %d distinct secrets, want %d", len(leaks), len(want))
	}
	for _, l := range leaks {
		key := l.RuleID + "/" + l.Fingerprint
		e, ok := want[key]
		if !ok {
			t.Errorf("unexpected leak %s %q", l.RuleID, l.Masked)
			continue
		}
		delete(want, key)
		if l.Count != e.count {
			t.Errorf("%s: occurrences = %d, want %d", l.RuleID, l.Count, e.count)
		}
		gotFiles := map[string]bool{}
		for _, p := range l.Files {
			gotFiles[filepath.Base(p)] = true
		}
		if len(gotFiles) != len(e.files) || len(l.Files) != len(e.files) {
			t.Errorf("%s: files = %v, want one entry per file %v", l.RuleID, l.Files, e.files)
		}
		for name := range e.files {
			if !gotFiles[name] {
				t.Errorf("%s: file %s is missing", l.RuleID, name)
			}
		}
		if l.Masked != Mask(e.value) {
			t.Errorf("%s: masked = %q, want %q", l.RuleID, l.Masked, Mask(e.value))
		}
		if len(l.Agents) != 1 || l.Agents[0] != "custom" {
			t.Errorf("%s: agents = %v, want [custom]", l.RuleID, l.Agents)
		}
	}
	for key := range want {
		t.Errorf("missing expected leak %s", key)
	}

	// The output must hold masked values and short paths only.
	for _, secret := range []string{fakeAWS, fakeGitHub, workflowOtherGH(), fakeSlack, fakeStripe, fakeOpenAI, fakeAnthropic} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("scan JSON holds a raw secret %q", secret)
		}
	}
	for _, f := range files {
		if strings.Contains(out.String(), f.body) && len(f.body) > 40 {
			t.Errorf("scan JSON holds a whole fixture body from %s", f.name)
		}
	}

	// The terminal report uses the same mask and the same path style.
	out.Reset()
	if code := runScanTo(home, []string{dir}, false, false, 0, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("text scan exit = %d, want 1", code)
	}
	text := out.String()
	if !strings.Contains(text, "secret(s) found") || !strings.Contains(text, Mask(fakeAWS)) {
		t.Errorf("text report = %q, want the masked AWS key and a count", text)
	}
	if !strings.Contains(text, filepath.ToSlash(filepath.Join("~", "logs"))) {
		t.Errorf("text report does not shorten the file path: %q", text)
	}
	for _, secret := range []string{fakeAWS, fakeGitHub, fakeSlack, fakeStripe, fakeOpenAI, fakeAnthropic} {
		if strings.Contains(text, secret) {
			t.Errorf("text report holds a raw secret %q", secret)
		}
	}
}

func TestWorkflowFixBase64Fixtures(t *testing.T) {
	home := t.TempDir()
	files := wfFixtures(t)
	dir := writeWorkflowFiles(t, home, files)

	var out, errOut bytes.Buffer
	code := runFixTo(home, []string{dir}, false, true, true, false, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("fix exit = %d, want 0 (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Redacted 15 occurrence(s)") {
		t.Errorf("fix output = %q, want 15 redacted occurrences", out.String())
	}
	after := map[string][]byte{}
	for _, f := range files {
		want := f.fixed
		if want == "" {
			want = f.body // negative fixtures must not change
		}
		got, err := os.ReadFile(filepath.Join(dir, f.name))
		if err != nil {
			t.Fatal(err)
		}
		after[f.name] = got
		if string(got) != want {
			t.Errorf("%s after fix = %q, want %q", f.name, got, want)
		}
	}
	// JSON and YAML fixtures keep their shape.
	for _, name := range []string{"std_padded.jsonl", "both.jsonl", "multi.jsonl", "one_candidate.jsonl"} {
		line := strings.TrimSuffix(string(after[name]), "\n")
		if !json.Valid([]byte(line)) {
			t.Errorf("%s is not valid JSON after fix: %s", name, line)
		}
	}
	for _, name := range []string{"url_padded.yaml", "k8s.yaml"} {
		if !strings.Contains(string(after[name]), "data:") || !strings.Contains(string(after[name]), "[REDACTED:") {
			t.Errorf("%s lost its YAML shape: %q", name, after[name])
		}
	}
	for _, name := range []string{"utf16le.txt", "utf16be.txt"} {
		if !bytes.HasPrefix(after[name], []byte{0xFF, 0xFE}) && !bytes.HasPrefix(after[name], []byte{0xFE, 0xFF}) {
			t.Errorf("%s lost its byte order mark: % x", name, after[name][:2])
		}
	}
	if got := string(after["url_raw.txt"]); !strings.HasSuffix(got, "\r\n") {
		t.Errorf("CRLF ending lost: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".agentleak-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}

	// A second fix finds nothing and changes no byte.
	out.Reset()
	code = runFixTo(home, []string{dir}, false, true, true, false, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Nothing to redact.") {
		t.Fatalf("second fix exit = %d, output %q; want 0 and Nothing to redact", code, out.String())
	}
	for _, f := range files {
		got, _ := os.ReadFile(filepath.Join(dir, f.name))
		if !bytes.Equal(got, after[f.name]) {
			t.Errorf("second fix changed %s", f.name)
		}
	}

	// A scan of the redacted folder finds nothing.
	out.Reset()
	if code := runScanTo(home, []string{dir}, false, true, 0, false, nil, &out, &errOut); code != 0 {
		t.Fatalf("scan after fix exit = %d, want 0 (out=%q err=%q)", code, out.String(), errOut.String())
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil || len(leaks) != 0 {
		t.Errorf("scan after fix = %d leaks, err %v; want none", len(leaks), err)
	}
}

func TestWorkflowChatDBBase64(t *testing.T) {
	dir := t.TempDir()
	other := workflowOtherGH()
	path := chatDB(t, dir, nil, map[string]string{
		"bubbleId:a": `{"t":"` + b64Std("id="+fakeAWS) + `"}`,
		"bubbleId:b": fakeGitHub,
		"bubbleId:c": `{"a":"` + b64Std("id="+fakeAWS) + `","b":"` + b64Std("token="+other) + `"}`,
		"bubbleId:d": fakeSlack + " " + b64Std("token="+fakeSlack),
		"bubbleId:e": `{"t":"` + b64Std("hello, nothing secret in here at all") + `"}`,
		"bubbleId:f": "line one\nGITHUB_TOKEN=" + fakeGitHub + "\nline three",
	})
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := runScanTo(dir, []string{path}, false, true, 0, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("chat scan exit = %d, want 1 (err=%q)", code, errOut.String())
	}
	var leaks []*Leak
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
		t.Fatalf("chat scan JSON is invalid: %v", err)
	}
	type count struct {
		n    int
		mask string
	}
	got := map[string]count{}
	for _, l := range leaks {
		got[l.RuleID+"/"+l.Fingerprint] = count{l.Count, l.Masked}
	}
	want := map[string]count{
		"aws-access-key/" + fingerprint([]byte(fakeAWS)):  {2, Mask(fakeAWS)},
		"github-token/" + fingerprint([]byte(fakeGitHub)): {2, Mask(fakeGitHub)},
		"github-token/" + fingerprint([]byte(other)):      {1, Mask(other)},
		"slack-token/" + fingerprint([]byte(fakeSlack)):   {2, Mask(fakeSlack)},
	}
	if len(got) != len(want) {
		t.Errorf("chat scan found %d distinct secrets, want %d: %+v", len(got), len(want), got)
	}
	for key, w := range want {
		g, ok := got[key]
		if !ok || g.n != w.n || g.mask != w.mask {
			t.Errorf("%s = %+v, want %+v", key, g, w)
		}
	}
	for _, secret := range []string{fakeAWS, fakeGitHub, other, fakeSlack} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("chat scan JSON holds a raw secret %q", secret)
		}
	}

	// The database is reported but never rewritten.
	if n, err := RedactFile(t.Context(), path); n != 0 || !errors.Is(err, errDatabase) {
		t.Errorf("RedactFile = %d, %v; want errDatabase", n, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("the chat database changed")
	}
	out.Reset()
	if code := runFixTo(dir, []string{path}, false, true, true, false, strings.NewReader(""), &out, &errOut); code != 1 {
		t.Errorf("fix on chat database exit = %d, want 1: the secret is still on disk", code)
	}
	if !strings.Contains(out.String(), "Not redacted") || !strings.Contains(out.String(), "only reads chat databases") {
		t.Errorf("fix output = %q / %q, want a Not redacted line and a reason", out.String(), errOut.String())
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("fix changed the chat database")
	}
}
