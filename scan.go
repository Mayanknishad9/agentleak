package main

import (
	"bufio"
	"bytes"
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
	Severity    string    `json:"severity"`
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
		if isChatDB(path) && bytes.HasPrefix(head, sqliteMagic) {
			return scanChatDB(path, fn)
		}
		return nil
	}
	for {
		line, err := readRecord(r)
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
func Scan(files []File) (leaks []*Leak, scanned int, size int64) {
	leaks, _, scanned, size = ScanFiltered(files, nil)
	return leaks, scanned, size
}

// ScanFiltered is like Scan, omitting findings whose fingerprint is in ignored
// and returning how many distinct ignored findings were hidden.
func ScanFiltered(files []File, ignored map[string]bool) (leaks []*Leak, hidden int, scanned int, size int64) {
	byKey := map[string]*Leak{}
	hiddenKeys := map[string]bool{}
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			continue
		}
		err = ScanFile(file.Path, func(f Finding) {
			key := fingerprint([]byte(f.Value))
			if ignored[key] {
				hiddenKeys[key] = true
				return
			}
			l := byKey[key]
			if l == nil {
				l = &Leak{RuleID: f.Rule.ID, Name: f.Rule.Name, Severity: f.Rule.Severity, Masked: Mask(f.Value), Fingerprint: key}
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
			size += file.Size
		}
	}
	for _, l := range byKey {
		leaks = append(leaks, l)
	}
	sort.Slice(leaks, func(i, j int) bool {
		if si, sj := severities[leaks[i].Severity], severities[leaks[j].Severity]; si != sj {
			return si < sj
		}
		return leaks[i].LastSeen.After(leaks[j].LastSeen)
	})
	return leaks, len(hiddenKeys), scanned, size
}

func addOnce(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}

// shortPath shows a path relative to home, which is shorter and hides the username.
func shortPath(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil {
		return filepath.ToSlash(filepath.Join("~", rel))
	}
	return p
}

// readRecord reads one line, or a whole PEM private key block when one starts
// on that line, so a key split over real newlines is matched as one secret.
func readRecord(r *bufio.Reader) ([]byte, error) {
	rec, err := r.ReadBytes('\n')
	i := bytes.LastIndex(rec, []byte("PRIVATE KEY-----"))
	if i < 0 || !bytes.Contains(rec, []byte("-----BEGIN ")) {
		return rec, err
	}
	for err == nil && len(rec)-i < 64<<10 && !bytes.Contains(rec[i:], []byte("-----END ")) {
		var line []byte
		line, err = r.ReadBytes('\n')
		rec = append(rec, line...)
	}
	return rec, err
}
