package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Source is one place an agent writes conversation or tool history to disk.
type Source struct {
	Agent string
	Path  string // a file or a directory, relative to the home directory
}

// Where each agent keeps transcripts, prompt history, pasted text, copies of
// edited files and shell snapshots. Credential files the agent needs to run
// (auth.json, .credentials.json) are deliberately not listed.
var sources = []Source{
	{"Claude Code", ".claude/projects"},
	{"Claude Code", ".claude/history.jsonl"},
	{"Claude Code", ".claude/paste-cache"},
	{"Claude Code", ".claude/file-history"},
	{"Claude Code", ".claude/shell-snapshots"},
	{"Claude Code", ".claude/todos"},
	{"Codex", ".codex/sessions"},
	{"Codex", ".codex/archived_sessions"},
	{"Codex", ".codex/history.jsonl"},
	{"Codex", ".codex/log"},
	{"Gemini CLI", ".gemini/tmp"},
	{"Copilot CLI", ".copilot/session-state"},
	{"Copilot CLI", ".copilot/history-session-state"},
	{"Copilot CLI", ".copilot/logs"},
	{"Cline / Roo", ".cline/data/tasks"},
	{"opencode", ".local/share/opencode/storage"},
	{"Aider", ".aider.chat.history.md"},
}

// File is a file to scan and the agent that wrote it.
type File struct {
	Agent string
	Path  string
	Size  int64
}

// skipNames are files inside those folders that hold the agent's own login.
var skipNames = map[string]bool{"auth.json": true, ".credentials.json": true, "credentials.json": true}

// Discover lists the text files under every source that exists. extra are
// user-given paths, labelled "custom".
func Discover(home string, extra []string) []File {
	var out []File
	add := func(agent, root string) {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable entries are skipped, not fatal
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if skipNames[strings.ToLower(d.Name())] || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() == 0 {
				return nil
			}
			out = append(out, File{Agent: agent, Path: p, Size: info.Size()})
			return nil
		})
	}
	for _, s := range sources {
		p := filepath.Join(home, filepath.FromSlash(s.Path))
		if _, err := os.Stat(p); err == nil {
			add(s.Agent, p)
		}
	}
	for _, p := range extra {
		add("custom", p)
	}
	return out
}

// isBinary reports a NUL byte in the first 8 KB: images, sqlite, archives.
func isBinary(head []byte) bool {
	if len(head) > 8192 {
		head = head[:8192]
	}
	return bytes.IndexByte(head, 0) >= 0
}
