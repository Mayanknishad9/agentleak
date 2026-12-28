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
	n, err := RedactFile(p)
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
	if _, err := RedactFile(p); !errors.Is(err, errSnapshot) {
		t.Errorf("err = %v, want errSnapshot", err)
	}
	if code := runFix(home, nil, false, true, true); code != 1 {
		t.Errorf("fix exit = %d, want 1: the secret is still on disk", code)
	}
}

func TestFixReportsSkippedFiles(t *testing.T) {
	home := t.TempDir()
	writeLog(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), fakeToken())
	if code := runFix(home, nil, false, true, false); code != 1 {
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
	if _, err := RedactFile(p); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); !info.ModTime().Equal(old) {
		t.Errorf("mtime = %v, want %v", info.ModTime(), old)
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
