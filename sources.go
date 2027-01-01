package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// File is a file to scan and the agent that wrote it.
type File struct {
	Agent string
	Path  string
	Size  int64
}

// ReadError records a file or folder that could not be read.
type ReadError struct {
	Path string
	Err  error
}

// reason is the error without the full path, which holds the username.
func (e ReadError) reason() string {
	var pe *fs.PathError
	if errors.As(e.Err, &pe) {
		return pe.Err.Error()
	}
	return e.Err.Error()
}

// skipNames are login files skipped for every adapter.
var skipNames = map[string]bool{"auth.json": true, ".credentials.json": true, "credentials.json": true}

// movedRoot maps an adapter path prefix to an environment variable that relocates
// that root (optionally nested under subdir, e.g. GEMINI_CLI_HOME holding .gemini).
type movedRoot struct {
	prefix string
	env    string
	subdir string
}

// movedBy names the variables that move an agent's folder. XDG_* variables
// replace ~/.config, ~/.local/share, or ~/.local/state rather than the agent's
// folder inside them, so the rest of the path is kept.
var movedBy = []movedRoot{
	{prefix: "~/.claude/", env: "CLAUDE_CONFIG_DIR"},
	{prefix: "~/.codex/", env: "CODEX_HOME"},
	{prefix: "~/.config/", env: "XDG_CONFIG_HOME"},
	{prefix: "~/.continue/", env: "CONTINUE_GLOBAL_DIR"},
	{prefix: "~/.copilot/", env: "COPILOT_HOME"},
	{prefix: "~/.gemini/", env: "GEMINI_CLI_HOME", subdir: ".gemini"},
	{prefix: "~/.grok/", env: "GROK_HOME"},
	{prefix: "~/.local/share/", env: "XDG_DATA_HOME"},
	{prefix: "~/.local/state/", env: "XDG_STATE_HOME"},
}

// expandPaths is expandPath plus the same path in the agent's moved folder.
func expandPaths(home, raw string) []string {
	out := []string{expandPath(home, raw)}
	for _, m := range movedBy {
		if dir := os.Getenv(m.env); dir != "" && strings.HasPrefix(raw, m.prefix) {
			out = append(out, filepath.Join(dir, m.subdir, filepath.FromSlash(raw[len(m.prefix):])))
		}
	}
	return out
}

// expandPath turns "~/x" and "$VAR/x" into an absolute path.
func expandPath(home, p string) string {
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, filepath.FromSlash(p[2:]))
	}
	return filepath.FromSlash(os.ExpandEnv(p))
}

// Discover lists the text files under every source that exists. extra are
// user-given paths, labelled "custom".
func Discover(home string, extra []string) []File {
	files, _ := DiscoverWithErrors(home, extra)
	return files
}

// DiscoverWithErrors lists the text files under every source that exists and
// reports paths that could not be read (including missing --path entries).
// Missing adapter folders and files deleted mid-walk are not errors.
func DiscoverWithErrors(home string, extra []string) ([]File, []ReadError) {
	return DiscoverWithErrorsSince(home, extra, time.Time{})
}

// DiscoverWithErrorsSince is DiscoverWithErrors, skipping files last changed
// before cutoff. A zero cutoff checks every file.
func DiscoverWithErrorsSince(home string, extra []string, cutoff time.Time) ([]File, []ReadError) {
	return discover(func(raw string) []string { return expandPaths(home, raw) }, extra, cutoff)
}

// discover is DiscoverWithErrors with its own way to expand an adapter's path.
func discover(expand func(raw string) []string, extra []string, cutoff time.Time) ([]File, []ReadError) {
	var out []File
	var readErrs []ReadError
	seen := map[string]bool{} // folders may overlap or link to each other
	add := func(agent, root string, skip []string) {
		// WalkDir does not follow a link at its root, and a moved log folder is often one.
		// A trailing separator makes it follow; that also works for Windows junctions.
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			root += string(filepath.Separator)
		} else if link, err := os.Lstat(root); err == nil && link.Mode()&fs.ModeSymlink != 0 {
			if real, err := filepath.EvalSymlinks(root); err == nil {
				root = real // fix must rewrite the file, not replace the link
			}
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if !os.IsNotExist(err) {
					readErrs = append(readErrs, ReadError{Path: p, Err: err})
				}
				return nil
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if skipNames[strings.ToLower(d.Name())] || contains(skip, d.Name()) || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				if !os.IsNotExist(err) {
					readErrs = append(readErrs, ReadError{Path: p, Err: err})
				}
				return nil
			}
			if info.Size() == 0 || seen[p] || (!cutoff.IsZero() && !changedSince(p, info, cutoff)) {
				return nil
			}
			seen[p] = true
			out = append(out, File{Agent: agent, Path: p, Size: info.Size()})
			return nil
		})
	}
	for _, a := range adapters {
		for _, raw := range a.Paths {
			for _, expanded := range expand(raw) {
				for _, p := range matchPath(expanded) {
					_, err := os.Stat(p)
					if err == nil {
						add(a.Name, p, a.Skip)
					} else if !os.IsNotExist(err) {
						readErrs = append(readErrs, ReadError{Path: p, Err: err})
					}
				}
			}
		}
	}
	for _, p := range extra {
		if _, err := os.Stat(p); err != nil {
			readErrs = append(readErrs, ReadError{Path: p, Err: err})
			continue
		}
		add("custom", p, nil)
	}
	return out, readErrs
}

// changedSince reports whether path or its SQLite -wal file changed on or after
// cutoff. A database can keep an old time while recent chats sit in -wal.
func changedSince(path string, info os.FileInfo, cutoff time.Time) bool {
	if !info.ModTime().Before(cutoff) {
		return true
	}
	wal, err := os.Stat(path + "-wal")
	return err == nil && !wal.ModTime().Before(cutoff)
}

// Source is one path checked by Discover and whether it exists on this machine.
type Source struct {
	Agent string
	Path  string
	Found bool
}

// Sources expands every adapter's paths the same way Discover does and reports
// whether each one exists on this machine.
func Sources(home string) []Source {
	return sources(func(raw string) []string { return expandPaths(home, raw) })
}

func sources(expand func(raw string) []string) []Source {
	var out []Source
	seen := map[string]bool{}
	for _, a := range adapters {
		for _, raw := range a.Paths {
			for _, expanded := range expand(raw) {
				key := a.ID + "\x00" + expanded
				if seen[key] {
					continue
				}
				seen[key] = true
				matches := matchPath(expanded)
				if len(matches) == 0 {
					out = append(out, Source{Agent: a.Name, Path: expanded, Found: false})
					continue
				}
				for _, p := range matches {
					_, err := os.Stat(p)
					out = append(out, Source{Agent: a.Name, Path: p, Found: err == nil})
				}
			}
		}
	}
	return out
}

// matchPath expands a "*" in the path. Other paths are returned as they are,
// so a home folder named "a[b]" is not read as a pattern.
func matchPath(p string) []string {
	if !strings.Contains(p, "*") {
		return []string{p}
	}
	found, _ := filepath.Glob(p)
	return found
}

// isBinary reports a NUL byte in the first 8 KB: images, sqlite, archives.
// UTF-16 text is full of them, so newLogReader decodes it first.
func isBinary(head []byte) bool {
	if len(head) > 8192 {
		head = head[:8192]
	}
	return bytes.IndexByte(head, 0) >= 0
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
