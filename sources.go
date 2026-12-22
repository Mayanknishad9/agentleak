package main

import (
	"bytes"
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
	var out []File
	add := func(agent, root string, skip []string) {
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
			if skipNames[strings.ToLower(d.Name())] || contains(skip, d.Name()) || !d.Type().IsRegular() {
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
	for _, a := range adapters {
		for _, raw := range a.Paths {
			for _, p := range matchPath(expandPath(home, raw)) {
				if _, err := os.Stat(p); err == nil {
					add(a.Name, p, a.Skip)
				}
			}
		}
	}
	for _, p := range extra {
		add("custom", p, nil)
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
