package main

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// chatDB builds a database with the tables Cursor uses, still open and in WAL
// mode like that of a running Cursor.
func chatDB(t *testing.T, dir string, items, chats map[string]string) string {
	t.Helper()
	path := filepath.Join(dir, "state.vscdb")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("PRAGMA journal_mode=WAL")
	exec("CREATE TABLE ItemTable (key TEXT, value BLOB)")
	exec("CREATE TABLE cursorDiskKV (key TEXT, value BLOB)")
	for k, v := range items {
		exec("INSERT INTO ItemTable VALUES (?, ?)", k, v)
	}
	for k, v := range chats {
		exec("INSERT INTO cursorDiskKV VALUES (?, ?)", k, []byte(v))
	}
	return path
}

func TestCursorDatabase(t *testing.T) {
	// A space and a # in the folder must survive the file: URL.
	dir := filepath.Join(t.TempDir(), "App Support #1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := chatDB(t, dir,
		map[string]string{
			"aiService.prompts":      `[{"text":"use ` + fakeStripe + `"}]`,
			"cursorAuth/accessToken": fakeOpenAI, // Cursor's own login: never reported
		},
		map[string]string{
			"bubbleId:a:b":      `{"text":"` + fakeGitHub + `"}`,
			"agentKv:blob:c":    `{"output":"` + fakeAWS + `"}`,
			"unrelatedThing:id": fakeSlack,
		})

	got := map[string]int{}
	if err := ScanFile(path, func(f Finding) { got[f.Value]++ }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[fakeStripe] != 1 || got[fakeGitHub] != 1 || got[fakeAWS] != 1 {
		t.Errorf("%d different findings, want the Stripe, GitHub and AWS keys once each", len(got))
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RedactFile(path); n != 0 || !errors.Is(err, errDatabase) {
		t.Errorf("RedactFile = %d, %v, want errDatabase", n, err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("the database was changed")
	}
}

func TestCursorWorkspaceStorageOnlyDatabase(t *testing.T) {
	home := t.TempDir()
	t.Setenv("APPDATA", filepath.Join(home, "none"))
	ws := filepath.Join(home, ".config", "Cursor", "User", "workspaceStorage", "abc")
	for _, name := range []string{"state.vscdb", filepath.Join("other.extension", "settings.json")} {
		p := filepath.Join(ws, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := Discover(home, nil)
	if len(files) != 1 || filepath.Base(files[0].Path) != "state.vscdb" {
		t.Errorf("got %v, want only state.vscdb", files)
	}
}
