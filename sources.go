package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// File is a file to scan and the agent that wrote it.
type File struct {
	Agent string
	Path  string
	Size  int64
}

// skipNames are login files skipped for every adapter.
var skipNames = map[string]bool{"auth.json": true, ".credentials.json": true, "credentials.json": true}

// movedBy names the variable that moves an agent's whole folder.
var movedBy = map[string]string{"~/.claude/": "CLAUDE_CONFIG_DIR", "~/.codex/": "CODEX_HOME"}

// expandPaths is expandPath plus the same path in the agent's moved folder.
func expandPaths(home, raw string) []string {
	out := []string{expandPath(home, raw)}
	for prefix, env := range movedBy {
		if dir := os.Getenv(env); dir != "" && strings.HasPrefix(raw, prefix) {
			out = append(out, filepath.Join(dir, filepath.FromSlash(raw[len(prefix):])))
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
	return discover(func(raw string) []string { return expandPaths(home, raw) }, extra, func(string) {})
}

// discover is Discover with its own way to expand an adapter's path. It calls
// lost for every file or folder that exists but cannot be read.
func discover(expand func(raw string) []string, extra []string, lost func(path string)) []File {
	var out []File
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
				lost(p)
				return nil // unreadable entries are skipped, not fatal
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
			if err != nil || info.Size() == 0 || seen[p] {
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
					if _, err := os.Stat(p); err == nil {
						add(a.Name, p, a.Skip)
					} else if !errors.Is(err, fs.ErrNotExist) {
						lost(p)
					}
				}
			}
		}
	}
	for _, p := range extra {
		add("custom", p, nil)
	}
	return out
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
