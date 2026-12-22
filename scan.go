package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Leak is one distinct secret and everywhere it was found.
type Leak struct {
	RuleID      string    `json:"rule"`
	Name        string    `json:"name"`
	Masked      string    `json:"masked"`
	Fingerprint string    `json:"fingerprint"` // sha256 prefix: compare runs without storing the secret
	Agents      []string  `json:"agents"`
	Files       []string  `json:"files"`
	Count       int       `json:"occurrences"`
	LastSeen    time.Time `json:"last_seen"`
}

// ScanFile streams one file line by line and calls fn for every finding.
func ScanFile(path string, fn func(f Finding)) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	r := bufio.NewReaderSize(fh, 1<<20)
	if head, _ := r.Peek(8192); isBinary(head) {
		return nil
	}
	for {
		line, err := r.ReadBytes('\n')
		for _, f := range FindLine(line) {
			fn(f)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Scan checks every file and groups the findings by secret.
func Scan(files []File) (leaks []*Leak, scanned int, bytes int64) {
	byKey := map[string]*Leak{}
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			continue
		}
		err = ScanFile(file.Path, func(f Finding) {
			sum := sha256.Sum256([]byte(f.Value))
			key := hex.EncodeToString(sum[:])[:12]
			l := byKey[key]
			if l == nil {
				l = &Leak{RuleID: f.Rule.ID, Name: f.Rule.Name, Masked: Mask(f.Value), Fingerprint: key}
				byKey[key] = l
			}
			l.Count++
			l.Agents = addOnce(l.Agents, file.Agent)
			l.Files = addOnce(l.Files, file.Path)
			if info.ModTime().After(l.LastSeen) {
				l.LastSeen = info.ModTime()
			}
		})
		if err == nil {
			scanned++
			bytes += file.Size
		}
	}
	for _, l := range byKey {
		leaks = append(leaks, l)
	}
	sort.Slice(leaks, func(i, j int) bool {
		if leaks[i].RuleID != leaks[j].RuleID {
			return severity(leaks[i].RuleID) < severity(leaks[j].RuleID)
		}
		return leaks[i].LastSeen.After(leaks[j].LastSeen)
	})
	return leaks, scanned, bytes
}

func addOnce(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}

// severity orders the report: keys that grant broad access first.
func severity(id string) int {
	order := []string{"private-key", "aws-access-key", "kubeconfig-credential", "github-token", "github-pat",
		"gitlab-token", "stripe-key", "anthropic-key", "openai-key", "db-url-password"}
	for i, v := range order {
		if v == id {
			return i
		}
	}
	return len(order)
}

// shortPath shows a path relative to home, which is shorter and hides the username.
func shortPath(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil {
		return filepath.ToSlash(filepath.Join("~", rel))
	}
	return p
}
