package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeToken() string { return "gh" + "p_" + strings.Repeat("A1b2", 9) }

func writeLog(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrivateKeyOverRealNewlines(t *testing.T) {
	key := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + strings.Repeat("q8Zz", 16) + "\n-----END RSA PRIVATE KEY-----"
	p := writeLog(t, filepath.Join(t.TempDir(), "out.txt"), "before\n"+key+"\nafter\n")
	n, err := RedactFile(t.Context(), p)
	if err != nil || n != 1 {
		t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
	}
	if got, _ := os.ReadFile(p); string(got) != "before\n[REDACTED:private-key]\nafter\n" {
		t.Errorf("got %q", got)
	}
}

func TestSnapshotIsReportedNotRedacted(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, ".claude", "file-history", "s1", "abc@v1"), "TOKEN="+fakeToken())
	leaks, _, _ := Scan(Discover(home, nil))
	if len(leaks) != 1 {
		t.Fatalf("got %d leaks, want 1", len(leaks))
	}
	if _, err := RedactFile(t.Context(), p); !errors.Is(err, errSnapshot) {
		t.Errorf("err = %v, want errSnapshot", err)
	}
	if code := runFix(home, nil, false, true, true, false); code != 1 {
		t.Errorf("fix exit = %d, want 1: the secret is still on disk", code)
	}
}

func TestGrokRewindSnapshotIsReportedNotRedacted(t *testing.T) {
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, ".grok", "sessions", "project", "session", "rewind_points.jsonl"), "TOKEN="+fakeToken())
	before, _ := os.ReadFile(p)
	leaks, _, _ := Scan(Discover(home, nil))
	if len(leaks) != 1 {
		t.Fatalf("got %d leaks, want 1", len(leaks))
	}
	if _, err := RedactFile(t.Context(), p); !errors.Is(err, errSnapshot) {
		t.Errorf("err = %v, want errSnapshot", err)
	}
	if code := runFix(home, nil, false, true, true, false); code != 1 {
		t.Errorf("fix exit = %d, want 1: the secret is still on disk", code)
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Errorf("rewind snapshot changed:\ngot  %q\nwant %q", after, before)
	}
}

func TestVSCodeChatIsReportedNotRedacted(t *testing.T) {
	home := t.TempDir()
	appData := filepath.Join(home, "AppData", "Roaming")
	t.Setenv("APPDATA", appData)
	flat := `{"version":3,"requests":[{"message":{"text":"TOKEN=` + fakeToken() + `"}}]}`
	log := `{"kind":0,"v":{"version":3,"requests":[]}}` + "\n" +
		`{"kind":2,"k":["requests"],"v":[{"message":{"text":"TOKEN=` + fakeToken() + `"}}]}` + "\n"

	want := map[string]string{}
	for _, root := range []string{appData, filepath.Join(home, "Library", "Application Support"), filepath.Join(home, ".config")} {
		for _, app := range []string{"Code", "Code - Insiders"} {
			user := filepath.Join(root, app, "User")
			for _, dir := range []string{
				filepath.Join(user, "workspaceStorage", "0a1b2c", "chatSessions"),
				filepath.Join(user, "globalStorage", "emptyWindowChatSessions"),
			} {
				want[writeLog(t, filepath.Join(dir, "old.json"), flat)] = flat
				want[writeLog(t, filepath.Join(dir, "new.jsonl"), log)] = log
			}
			// VS Code keeps its sign-in entries here.
			writeLog(t, filepath.Join(user, "globalStorage", "state.vscdb"), fakeToken())
		}
	}

	leaks, _, _ := Scan(Discover(home, nil))
	found := map[string]bool{}
	for _, l := range leaks {
		for _, f := range l.Files {
			found[f] = true
			if _, ok := want[f]; !ok {
				t.Errorf("scanned %s, which is not a chat", f)
			}
		}
	}
	for f := range want {
		if !found[f] {
			t.Errorf("no leak found in %s", f)
		}
		if n, err := RedactFile(t.Context(), f); n != 0 || !errors.Is(err, errVSCodeChat) {
			t.Errorf("RedactFile(%s) = %d, %v; want 0, errVSCodeChat", f, n, err)
		}
	}
	if code := runFix(home, nil, false, true, true, false); code != 1 {
		t.Errorf("fix exit = %d, want 1: the secret is still on disk", code)
	}
	for f, before := range want {
		if after, _ := os.ReadFile(f); string(after) != before {
			t.Errorf("%s changed", f)
		}
	}

	t.Chdir(filepath.Join(home, ".config", "Code", "User", "globalStorage", "emptyWindowChatSessions"))
	if _, err := RedactFile(t.Context(), "new.jsonl"); !errors.Is(err, errVSCodeChat) {
		t.Errorf("relative path: err = %v, want errVSCodeChat", err)
	}
}

func TestFixReportsSkippedFiles(t *testing.T) {
	home := t.TempDir()
	writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), fakeToken())
	if code := runFix(home, nil, false, true, false, false); code != 1 {
		t.Errorf("fix exit = %d, want 1 for a file written just now", code)
	}
}

func TestReplaceRefusesChangedFile(t *testing.T) {
	dir := t.TempDir()
	path, tmp := writeLog(t, filepath.Join(dir, "log"), "one\n"), writeLog(t, filepath.Join(dir, "tmp"), "redacted\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	writeLog(t, path, "one\ntwo\n")
	if err := replaceUnchanged(tmp, path, info); err == nil {
		t.Error("replaced a file that had grown")
	}
	if got, _ := os.ReadFile(path); string(got) != "one\ntwo\n" {
		t.Errorf("lost lines: %q", got)
	}
}

func TestRedactKeepsModTime(t *testing.T) {
	p := writeLog(t, filepath.Join(t.TempDir(), "log"), fakeToken())
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := RedactFile(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); !info.ModTime().Equal(old) {
		t.Errorf("mtime = %v, want %v", info.ModTime(), old)
	}
}

func wrappedToken(s string) string { return s[:len(s)/2] + "\n" + s[len(s)/2:] }

func scanFileValues(t *testing.T, path string) []string {
	t.Helper()
	var vals []string
	if err := ScanFile(path, func(f Finding) { vals = append(vals, f.Value) }); err != nil {
		t.Fatal(err)
	}
	return vals
}

func TestScanFileWrappedTokens(t *testing.T) {
	gh := len("ghp_")
	other := "gh" + "p_" + rep("Z9y8", 9)
	tests := []struct {
		name, body string
		want       []string
	}{
		{"LF", "x=" + fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + "\n", []string{fakeGitHub}},
		{"CRLF", "x=" + fakeGitHub[:gh+18] + "\r\n" + fakeGitHub[gh+18:] + "\r\n", []string{fakeGitHub}},
		{"JSON escaped newline", `{"t":"` + fakeGitHub[:gh+18] + `\n` + fakeGitHub[gh+18:] + `"}` + "\n", []string{fakeGitHub}},
		{"ordinary and wrapped of same rule", fakeGitHub + "\n" + other[:gh+18] + "\n" + other[gh+18:] + "\n", []string{fakeGitHub, other}},
		{"ordinary and wrapped of different rules", fakeAWS + "\n" + fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + "\n", []string{fakeAWS, fakeGitHub}},
		{"multiple wrapped across boundaries", fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + " " + fakeAWS[:3] + "\n" + fakeAWS[3:] + "\n", []string{fakeGitHub, fakeAWS}},
		{"complete token then unrelated text", fakeGitHub + "\nA1b2A1b2\n", []string{fakeGitHub}},
		{"final record without newline", fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:], []string{fakeGitHub}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), tt.body)
			got := scanFileValues(t, p)
			if len(got) != len(tt.want) {
				t.Fatalf("ScanFile values = %q, want %q", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("value %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestScanFileOversizedRecordKeepsOrdinary(t *testing.T) {
	body := "prefix " + fakeGitHub + " " + strings.Repeat("x", maxWrappedSize) + "\n"
	p := writeLog(t, filepath.Join(t.TempDir(), "big.txt"), body)
	got := scanFileValues(t, p)
	if len(got) != 1 || got[0] != fakeGitHub {
		t.Fatalf("ScanFile values = %q, want the ordinary token", got)
	}
}

func TestScanFileWrappedDoesNotDuplicate(t *testing.T) {
	gh := len("ghp_")
	p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), fakeGitHub[:gh+18]+"\n"+fakeGitHub[gh+18:]+"\n")
	if got := scanFileValues(t, p); len(got) != 1 {
		t.Fatalf("wrapped token found %d times, want 1: %q", len(got), got)
	}
	// A wrapped and an ordinary copy of the same token are one leak with two
	// occurrences and the same fingerprint.
	other := "gh" + "p_" + rep("Z9y8", 9)
	p = writeLog(t, filepath.Join(t.TempDir(), "log.txt"), other+"\n"+other[:gh+18]+"\n"+other[gh+18:]+"\n")
	leaks, _, _ := Scan([]File{{"custom", p, 1}})
	if len(leaks) != 1 {
		t.Fatalf("got %d leaks, want 1: %+v", len(leaks), leaks)
	}
	if leaks[0].Count != 2 || leaks[0].Fingerprint != fingerprint([]byte(other)) {
		t.Errorf("leak = %+v, want 2 occurrences of the same token", leaks[0])
	}
}

func TestScanFileKeepsPrivateKey(t *testing.T) {
	key := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + strings.Repeat("q8Zz", 16) + "\n-----END RSA PRIVATE KEY-----"
	p := writeLog(t, filepath.Join(t.TempDir(), "priv.txt"), "before\n"+key+"\nafter\n")
	got := scanFileValues(t, p)
	if len(got) != 1 || !strings.HasPrefix(got[0], "-----BEGIN ") {
		t.Fatalf("ScanFile values = %q, want one private key", got)
	}
}

func TestRedactFileWrapped(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	other := "gh" + "p_" + rep("Z9y8", 9)
	tests := []struct {
		name, body, want string
		wantN            int
	}{
		{"LF", "before=" + first + "\n" + second + " after\n", "before=[REDACTED:github-token] after\n", 1},
		{"CRLF", "before=" + first + "\r\n" + second + " after\r\n", "before=[REDACTED:github-token] after\r\n", 1},
		{"JSON escaped newline", `{"t":"` + first + `\n` + second + `"}` + "\n", `{"t":"[REDACTED:github-token]"}` + "\n", 1},
		{"ordinary and wrapped together", fakeAWS + "\n" + first + "\n" + second + "\n", "[REDACTED:aws-access-key]\n[REDACTED:github-token]\n", 2},
		{"multiple wrapped across boundaries", first + "\n" + second + " " + other[:gh+18] + "\n" + other[gh+18:] + "\n", "[REDACTED:github-token] [REDACTED:github-token]\n", 2},
		{"UTF-8 before wrapped token", "héllo→ " + first + "\n" + second + " after\n", "héllo→ [REDACTED:github-token] after\n", 1},
		{"no trailing newline", first + "\n" + second, "[REDACTED:github-token]", 1},
		{"two escaped tokens in one JSON record", `{"a":"` + first + `\n` + second + `","b":"` + other[:gh+18] + `\n` + other[gh+18:] + `"}` + "\n", `{"a":"[REDACTED:github-token]","b":"[REDACTED:github-token]"}` + "\n", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "log.txt"), tt.body)
			before, _ := os.Stat(p)
			n, err := RedactFile(t.Context(), p)
			if err != nil || n != tt.wantN {
				t.Fatalf("RedactFile = %d, %v; want %d, nil", n, err, tt.wantN)
			}
			got, _ := os.ReadFile(p)
			if string(got) != tt.want {
				t.Fatalf("redacted = %q, want %q", got, tt.want)
			}
			if strings.Contains(string(got), "ghp_") || strings.Contains(string(got), "A1b2") {
				t.Error("secret part left in file")
			}
			if after, _ := os.Stat(p); after.Mode().Perm() != before.Mode().Perm() {
				t.Errorf("mode changed from %v to %v", before.Mode().Perm(), after.Mode().Perm())
			}
			// A second fix must be safe and change nothing.
			n, err = RedactFile(t.Context(), p)
			if err != nil || n != 0 {
				t.Fatalf("second RedactFile = %d, %v; want 0, nil", n, err)
			}
			after, _ := os.ReadFile(p)
			if string(after) != tt.want {
				t.Errorf("second fix changed the file: %q", after)
			}
		})
	}
}

func TestCrossBoundaryOverlapConsistent(t *testing.T) {
	// Token 1 is a pypi token wrapped across A-B; it covers the prefix of a
	// ghs_ token that is wrapped across B-C. The two original spans overlap
	// inside B. ScanFile and RedactFile must keep the same earlier finding.
	body := []byte(rep("Zz9_", 30))
	copy(body[99:103], []byte("ghs_"))
	token1 := "pypi-" + string(body[:114])
	bContent := token1[104:]
	token2 := bContent + rep("Q7w6", 7)
	data := "before " + token1[:104] + "\n" + bContent + "\n" + token2[len(bContent):] + "\n"

	p := writeLog(t, filepath.Join(t.TempDir(), "overlap.txt"), data)
	vals := scanFileValues(t, p)
	if len(vals) != 1 || vals[0] != token1 {
		t.Fatalf("ScanFile values = %q, want only the pypi token", vals)
	}
	n, err := RedactFile(t.Context(), p)
	if err != nil || n != 1 {
		t.Fatalf("RedactFile = %d, %v; want 1, nil", n, err)
	}
	want := "before [REDACTED:pypi-token]\n" + token2[len(bContent):] + "\n"
	got, _ := os.ReadFile(p)
	if string(got) != want {
		t.Errorf("redacted = %q, want %q", got, want)
	}
	if vals := scanFileValues(t, p); len(vals) != 0 {
		t.Errorf("after redaction ScanFile found %q", vals)
	}
}

func TestPlanRecord(t *testing.T) {
	r := &rules[0]
	rec := []byte("0123456789")
	own := []Finding{{Rule: r, Start: 2, End: 5}, {Rule: r, Start: 5, End: 8}}
	cross := []Finding{{Rule: r, Start: 8, End: 14}}
	kept, skip := planRecord(rec, own, cross, 0)
	if len(kept) != 3 || kept[0].Start != 2 || kept[1].Start != 5 || kept[2].Start != 8 || skip != 4 {
		t.Fatalf("kept=%+v skip=%d", kept, skip)
	}
	// A finding that starts before cursor is already covered.
	kept, skip = planRecord(rec, own, cross, 5)
	if len(kept) != 2 || kept[0].Start != 5 || kept[1].Start != 8 || skip != 4 {
		t.Fatalf("with cursor: kept=%+v skip=%d", kept, skip)
	}
	// Overlapping findings keep the earlier one.
	kept, _ = planRecord(rec, []Finding{{Rule: r, Start: 1, End: 9}}, []Finding{{Rule: r, Start: 4, End: 12}}, 0)
	if len(kept) != 1 || kept[0].Start != 1 || kept[0].End != 9 {
		t.Fatalf("overlap: kept=%+v", kept)
	}
}

func TestRedactFileEmpty(t *testing.T) {
	p := writeLog(t, filepath.Join(t.TempDir(), "empty.log"), "")
	if n, err := RedactFile(t.Context(), p); err != nil || n != 0 {
		t.Fatalf("RedactFile = %d, %v; want 0, nil", n, err)
	}
	if got, _ := os.ReadFile(p); len(got) != 0 {
		t.Errorf("empty file changed: %q", got)
	}
}

func TestScanFromWrapped(t *testing.T) {
	gh := len("ghp_")
	first, second := fakeGitHub[:gh+18], fakeGitHub[gh+18:]
	wrappedValues := func(path string, offset int64) ([]string, int64) {
		t.Helper()
		var vals []string
		next, err := scanFrom(path, offset, func(f Finding) { vals = append(vals, f.Value) })
		if err != nil {
			t.Fatal(err)
		}
		return vals, next
	}

	// Wrapped token already in the file before the first scan.
	dir := t.TempDir()
	p := writeLog(t, filepath.Join(dir, "a.log"), "before="+first+"\n"+second+"\n")
	vals, next := wrappedValues(p, 0)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Fatalf("values = %q, want the wrapped token", vals)
	}
	if want := int64(len("before=" + first + "\n")); next != want {
		t.Errorf("offset = %d, want start of last record %d", next, want)
	}

	// The first part arrives in one run; the rest is appended before the next.
	p = writeLog(t, filepath.Join(dir, "b.log"), "clean\n"+first+"\n")
	vals, next = wrappedValues(p, 0)
	if len(vals) != 0 {
		t.Fatalf("partial values = %q, want nothing", vals)
	}
	if want := int64(len("clean\n")); next != want {
		t.Fatalf("partial offset = %d, want %d", next, want)
	}
	if err := os.WriteFile(p, []byte("clean\n"+first+"\n"+second+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vals, next = wrappedValues(p, next)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Fatalf("completed values = %q, want the wrapped token", vals)
	}
	if want := int64(len("clean\n" + first + "\n")); next != want {
		t.Errorf("completed offset = %d, want %d", next, want)
	}

	// Growth of an incomplete final record keeps the record before it too.
	p = writeLog(t, filepath.Join(dir, "c.log"), first+"\n"+second)
	vals, next = wrappedValues(p, 0)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Fatalf("final values = %q, want the wrapped token", vals)
	}
	if next != 0 {
		t.Errorf("offset with incomplete final record = %d, want 0", next)
	}

	// A UTF-8 record before the wrapped token keeps byte offsets exact.
	p = writeLog(t, filepath.Join(dir, "u.log"), "héllo→\n"+first+"\n"+second+"\n")
	vals, next = wrappedValues(p, 0)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Fatalf("UTF-8 values = %q, want the wrapped token", vals)
	}
	if want := int64(len("héllo→\n" + first + "\n")); next != want {
		t.Errorf("UTF-8 offset = %d, want %d", next, want)
	}

	// A large record before the wrapped token keeps the offset after it.
	bigLine := strings.Repeat("a", 70000) + "\n"
	p = writeLog(t, filepath.Join(dir, "big.log"), bigLine+first+"\n"+second+"\n")
	vals, next = wrappedValues(p, 0)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Fatalf("large-record values = %q, want the wrapped token", vals)
	}
	if want := int64(len(bigLine) + len(first) + 1); next != want {
		t.Errorf("large-record offset = %d, want %d", next, want)
	}

	// Truncation resets the offset as before.
	p = writeLog(t, filepath.Join(dir, "d.log"), strings.Repeat("a\n", 100))
	_, next = wrappedValues(p, 0)
	if next == 0 {
		t.Fatal("offset did not advance")
	}
	if err := os.WriteFile(p, []byte(first+"\n"+second+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vals, _ = wrappedValues(p, next)
	if len(vals) != 1 || vals[0] != fakeGitHub {
		t.Errorf("after truncation values = %q, want the wrapped token", vals)
	}
}

var scanSink int

func BenchmarkScanFile(b *testing.B) {
	gh := len("ghp_")
	wrapped := fakeGitHub[:gh+18] + "\n" + fakeGitHub[gh+18:] + "\n"
	line := "ordinary log line with words and numbers 12345\n"
	inputs := []struct {
		name string
		body string
	}{
		{"ordinary_logs", strings.Repeat(line, 4000)},
		{"ordinary_with_complete_tokens", strings.Repeat("token="+fakeGitHub+"\n", 2000)},
		{"separator_heavy", strings.Repeat("word other more\n", 12000)},
		{"large_record_over_limit", strings.Repeat("x", maxWrappedSize) + " " + fakeGitHub + "\n" + "tail\n"},
		{"repeated_keywords", strings.Repeat("ghp_\n", 20000)},
		{"wrapped_near_end", strings.Repeat(line, 3990) + wrapped},
		{"long_token_run", "x=" + strings.Repeat("ghp_", 3000) + "\n"},
	}
	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "scan.log")
			if err := os.WriteFile(path, []byte(in.body), 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n := 0
				if err := ScanFile(path, func(Finding) { n++ }); err != nil {
					b.Fatal(err)
				}
				scanSink += n
			}
		})
	}
}

func TestDiscoverFollowsMovedFolders(t *testing.T) {
	home, moved := t.TempDir(), t.TempDir()
	writeLog(t, filepath.Join(moved, "projects", "p", "s.jsonl"), "x")
	t.Run("variable", func(t *testing.T) {
		t.Setenv("CLAUDE_CONFIG_DIR", moved)
		if got := Discover(home, nil); len(got) != 1 {
			t.Errorf("got %v, want one file", got)
		}
	})
	t.Run("variable set to the default folder", func(t *testing.T) {
		home := t.TempDir()
		writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), "x")
		t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
		if got := Discover(home, nil); len(got) != 1 {
			t.Errorf("got %v, want the file once", got)
		}
	})
	t.Run("link", func(t *testing.T) {
		link := filepath.Join(home, ".claude", "projects")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(moved, "projects")
		if runtime.GOOS == "windows" { // junctions need no privilege, symlinks do
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
				t.Fatalf("mklink: %v %s", err, out)
			}
		} else if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if got := Discover(home, nil); len(got) != 1 {
			t.Errorf("got %v, want one file", got)
		}
	})
}
