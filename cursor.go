package main

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// errDatabase is returned by RedactFile for a chat database: rewriting rows
// under a running editor could damage its chats.
var errDatabase = errors.New("chats in Cursor's database can't be redacted: delete the chat in Cursor")

var sqliteMagic = []byte("SQLite format 3\x00")

// chatQueries read only chat text. The same database holds Cursor's own login
// tokens (cursorAuth/*, secret://*), which must never be reported.
var chatQueries = []string{
	`SELECT value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%'
	 OR key LIKE 'agentKv:%' OR key LIKE 'checkpointId:%'`,
	`SELECT value FROM ItemTable WHERE key IN ('aiService.prompts', 'aiService.generations',
	 'workbench.panel.aichat.view.aichat.chatdata')`,
}

func isChatDB(path string) bool { return filepath.Base(path) == "state.vscdb" }

// scanChatDB calls fn for every finding in a Cursor chat database. It opens
// the database read-only, so it is safe while Cursor runs.
func scanChatDB(path string, fn func(Finding)) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // file:///C:/...
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&_pragma=busy_timeout(2000)"}).String())
	if err != nil {
		return err
	}
	defer db.Close()
	for _, q := range chatQueries {
		if err := scanRows(db, q, fn); err != nil && !strings.Contains(err.Error(), "no such table") {
			return err
		}
	}
	return nil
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
