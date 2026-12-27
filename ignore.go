package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// ignoredEntry records one reviewed finding fingerprint that should be ignored.
// It never stores the secret itself or its masked preview.
type ignoredEntry struct {
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason,omitempty"`
	Added       time.Time `json:"added"`
}

type ignoreFile struct {
	Ignored []ignoredEntry `json:"ignored"`
}

// ignorePath returns the default path for the ignore file in the user's config folder.
func ignorePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "agentleak", "ignore.json"), nil
}

// loadIgnored reads ignored entries from path. A missing file returns an empty list.
func loadIgnored(path string) ([]ignoredEntry, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f ignoreFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return f.Ignored, nil
}

// ignoredSet converts ignored entries into a lookup map by fingerprint.
func ignoredSet(entries []ignoredEntry) map[string]bool {
	if len(entries) == 0 {
		return nil
	}
	m := make(map[string]bool, len(entries))
	for _, e := range entries {
		m[e.Fingerprint] = true
	}
	return m
}

// saveIgnored atomically writes entries to path with owner-only permissions.
func saveIgnored(path string, entries []ignoredEntry) error {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Fingerprint < entries[j].Fingerprint })
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if entries == nil {
		entries = []ignoredEntry{}
	}
	data, err := json.MarshalIndent(ignoreFile{Ignored: entries}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".ignore-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// validateFingerprint ensures users pass a 12-hex-char SHA-256 prefix instead of a raw secret.
func validateFingerprint(fp string) error {
	if !fingerprintRe.MatchString(fp) {
		return fmt.Errorf("invalid fingerprint %q: pass the 12-character hex fingerprint from \"agentleak scan --json\", never the secret itself", fp)
	}
	return nil
}

// addIgnored adds or updates a fingerprint in path.
func addIgnored(path, fp, reason string, now time.Time) error {
	if err := validateFingerprint(fp); err != nil {
		return err
	}
	entries, err := loadIgnored(path)
	if err != nil {
		return err
	}
	for i := range entries {
		if entries[i].Fingerprint == fp {
			entries[i].Reason = reason
			entries[i].Added = now
			return saveIgnored(path, entries)
		}
	}
	entries = append(entries, ignoredEntry{Fingerprint: fp, Reason: reason, Added: now})
	return saveIgnored(path, entries)
}

// removeIgnored removes a fingerprint from path and reports whether it was present.
func removeIgnored(path, fp string) (bool, error) {
	if err := validateFingerprint(fp); err != nil {
		return false, err
	}
	entries, err := loadIgnored(path)
	if err != nil {
		return false, err
	}
	out := make([]ignoredEntry, 0, len(entries))
	removed := false
	for _, e := range entries {
		if e.Fingerprint == fp {
			removed = true
			continue
		}
		out = append(out, e)
	}
	if !removed {
		return false, nil
	}
	return true, saveIgnored(path, out)
}

// filterFindings removes findings whose fingerprint is in ignored.
func filterFindings(fs []Finding, ignored map[string]bool) []Finding {
	if len(ignored) == 0 || len(fs) == 0 {
		return fs
	}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if ignored[fingerprint([]byte(f.Value))] {
			continue
		}
		out = append(out, f)
	}
	return out
}
