//go:build !js

package main

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// errDatabase is returned by RedactFile for a chat database: rewriting rows
// under a running agent could damage its chats.
var errDatabase = errors.New("agentleak only reads chat databases. Delete the chat in the agent that saved it")

var sqliteMagic = []byte("SQLite format 3\x00")

// Kilo Code and opencode store chat text in the same three data columns.
var openCodeMessages = []string{
	`SELECT data FROM message`, // v1
	`SELECT data FROM part`,
	`SELECT data FROM session_message`, // v2
}

// chatDBs maps a database's file name to the queries that read its chat text.
// The same databases can hold the agent's own logins (Cursor's cursorAuth/*,
// opencode's credential table), which must never be reported.
var chatDBs = map[string][]string{
	"state.vscdb": {
		`SELECT value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%'
		 OR key LIKE 'agentKv:%' OR key LIKE 'checkpointId:%'`,
		`SELECT value FROM ItemTable WHERE key IN ('aiService.prompts', 'aiService.generations',
		 'workbench.panel.aichat.view.aichat.chatdata')`,
	},
	"thread_history_*.sqlite": { // Codex
		`SELECT item_json FROM thread_items`,
		`SELECT item_json FROM thread_realtime_items`,
	},
	"kilo.db": openCodeMessages,
	"opencode*.db": append(openCodeMessages,
		`SELECT data FROM session_part`,
		`SELECT payload FROM session_inbox`,
		`SELECT output FROM job`,
	),
	"sessions.db": { // Goose
		`SELECT content_json FROM messages`,
		`SELECT content_json FROM thread_messages`,
	},
}

// chatQueries returns the queries for a chat database, or nil for other files.
func chatQueries(path string) []string {
	for pattern, queries := range chatDBs {
		if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
			return queries
		}
	}
	return nil
}

func isChatDB(path string) bool { return chatQueries(path) != nil }

// scanChatDB calls fn for every finding in a chat database. It opens the
// database read-only, so it is safe while the agent runs.
func scanChatDB(path string, fn func(Finding)) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // file:///C:/...
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: p, RawQuery: chatDBOptions(path)}).String())
	if err != nil {
		return err
	}
	defer db.Close()
	for _, q := range chatQueries(path) {
		if err := scanRows(db, q, fn); err != nil && !strings.Contains(err.Error(), "no such table") {
			return err
		}
	}
	if distro, _ := splitWSLPath(path); distro != "" {
		if wal, err := os.Stat(path + "-wal"); err == nil && wal.Size() > 0 {
			return errWAL
		}
	}
	return nil
}

// errWAL is returned for a database in WSL that was only read in part.
var errWAL = errors.New("the newest chats are in its -wal file, which cannot be read from Windows")

// chatDBOptions opens a database read-only. File locks don't work over
// \\wsl.localhost, so there SQLite must read without them, and then ignores
// the -wal file.
func chatDBOptions(path string) string {
	if distro, _ := splitWSLPath(path); distro != "" {
		return "mode=ro&immutable=1"
	}
	return "mode=ro&_pragma=busy_timeout(2000)"
}

func scanRows(db *sql.DB, query string, fn func(Finding)) error {
	rows, err := db.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v sql.RawBytes
		if err := rows.Scan(&v); err != nil {
			return err
		}
		for _, line := range bytes.Split(v, []byte("\n")) {
			for _, f := range FindLine(line) {
				fn(f)
			}
		}
	}
	return rows.Err()
}
