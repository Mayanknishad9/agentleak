package main

import (
	"bytes"
	"fmt"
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

// adapterIDs returns every known adapter id in sorted order.
func adapterIDs() []string {
	ids := make([]string, len(adapters))
	for i, a := range adapters {
		ids[i] = a.ID
	}
	return ids
}

// validateAgents checks that every id matches a known adapter and returns them
// as a set, or nil when no filter was given.
func validateAgents(ids []string) (map[string]bool, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	known := map[string]bool{}
	for _, a := range adapters {
		known[a.ID] = true
	}
	want := map[string]bool{}
	for _, id := range ids {
		if !known[id] {
			return nil, fmt.Errorf("unknown agent %q (valid: %s)", id, strings.Join(adapterIDs(), ", "))
		}
		want[id] = true
	}
	return want, nil
}

// Discover lists the text files under every source that exists. extra are
// user-given paths, labelled "custom".
func Discover(home string, extra []string) []File {
	files, _ := DiscoverAgents(home, extra, nil)
	return files
}

// DiscoverAgents is like Discover, limited to the adapter IDs in agentIDs when
// non-empty. Extra --path entries are always included.
func DiscoverAgents(home string, extra, agentIDs []string) ([]File, error) {
	want, err := validateAgents(agentIDs)
	if err != nil {
		return nil, err
	}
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
		if want != nil && !want[a.ID] {
			continue
		}
		for _, raw := range a.Paths {
			for _, expanded := range expandPaths(home, raw) {
				for _, p := range matchPath(expanded) {
					if _, err := os.Stat(p); err == nil {
						add(a.Name, p, a.Skip)
					}
				}
			}
		}
	}
	for _, p := range extra {
		add("custom", p, nil)
	}
	return out, nil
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
