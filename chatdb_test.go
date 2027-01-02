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
	if n, err := RedactFile(t.Context(), path); n != 0 || !errors.Is(err, errDatabase) {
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

func TestAgentDatabases(t *testing.T) {
	for _, tc := range []struct {
		agent, path string
		wantCount   int
		setup       string
	}{
		{"Codex", ".codex/thread_history_1.sqlite", 1,
			`CREATE TABLE thread_items (item_json TEXT); INSERT INTO thread_items VALUES ('{"text":"` + fakeGitHub + `"}')`},
		{"opencode", ".local/share/opencode/opencode.db", 1,
			`CREATE TABLE session_message (data TEXT); INSERT INTO session_message VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE credential (value TEXT); INSERT INTO credential VALUES ('` + fakeOpenAI + `')`},
		{"opencode", ".local/share/opencode/opencode-local.db", 1,
			`CREATE TABLE part (data TEXT); INSERT INTO part VALUES ('{"text":"` + fakeGitHub + `"}')`},
		{"Kilo Code", ".local/share/kilo/kilo.db", 3,
			`CREATE TABLE message (data TEXT); INSERT INTO message VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE part (data TEXT); INSERT INTO part VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE session_message (data TEXT); INSERT INTO session_message VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE credential (value TEXT); INSERT INTO credential VALUES ('` + fakeOpenAI + `')`},
		{"Goose", ".local/share/goose/sessions/sessions.db", 2,
			`CREATE TABLE messages (content_json TEXT);
			 INSERT INTO messages VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE thread_messages (content_json TEXT);
			 INSERT INTO thread_messages VALUES ('{"text":"` + fakeGitHub + `"}');
			 CREATE TABLE credentials (value TEXT);
			 INSERT INTO credentials VALUES ('` + fakeOpenAI + `')`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("CODEX_HOME", "")
			t.Setenv("APPDATA", filepath.Join(home, "none"))
			path := filepath.Join(home, filepath.FromSlash(tc.path))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			if _, err := db.Exec("PRAGMA journal_mode=WAL; " + tc.setup); err != nil {
				t.Fatal(err)
			}
			leaks, _, _ := Scan(Discover(home, nil))
			if len(leaks) != 1 || leaks[0].RuleID != "github-token" || leaks[0].Agents[0] != tc.agent || leaks[0].Count != tc.wantCount {
				t.Fatalf("got %d leaks, want only the GitHub token from %s", len(leaks), tc.agent)
			}
			if _, err := RedactFile(t.Context(), path); !errors.Is(err, errDatabase) {
				t.Errorf("RedactFile = %v, want errDatabase", err)
			}
		})
	}
}
