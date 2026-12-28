package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	r, err := newLogReader(fh, 0)
	if err != nil {
		return err
	}
	if head, _ := r.Peek(8192); isBinary(head) {
		if isChatDB(path) && bytes.HasPrefix(head, sqliteMagic) {
			return scanChatDB(path, fn)
		}
		return nil
	}
	for {
		line, err := readRecord(r.Reader)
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

// Report is the result of a scan.
type Report struct {
	Leaks      []*Leak
	Files      []File
	Scanned    int
	Size       int64
	Notes      []string // what was not scanned, and why
	Incomplete bool     // logs that should have been read were not

	byKey map[string]*Leak
}

// Scan checks every file and groups the findings by secret.
func Scan(files []File) (leaks []*Leak, scanned int, size int64) {
	r := scanFiles(files)
	return r.sorted(), r.Scanned, r.Size
}

// scanAll scans the home folder, extra and the WSL distributions. Stopped
// distributions are only scanned with withStopped, because that starts them.
func scanAll(home string, extra []string, withStopped bool) *Report {
	r := scanFiles(Discover(home, extra))
	r.addWSL(withStopped)
	r.Leaks = r.sorted()
	return r
}

func scanFiles(files []File) *Report {
	r := &Report{Files: files, byKey: map[string]*Leak{}}
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			continue
		}
		err = ScanFile(file.Path, func(f Finding) { r.add(file, info.ModTime(), f) })
		if err == nil {
			r.Scanned++
			r.Size += file.Size
		}
	}
	return r
}

func (r *Report) add(file File, modified time.Time, f Finding) {
	key := fingerprint([]byte(f.Value))
	l := r.byKey[key]
	if l == nil {
		l = &Leak{RuleID: f.Rule.ID, Name: f.Rule.Name, Severity: f.Rule.Severity, Masked: Mask(f.Value), Fingerprint: key}
		r.byKey[key] = l
	}
	l.Count++
	l.Agents = addOnce(l.Agents, file.Agent)
	l.Files = addOnce(l.Files, file.Path)
	if modified.After(l.LastSeen) {
		l.LastSeen = modified
	}
}

// sorted lists the leaks, the most severe and then the latest first.
func (r *Report) sorted() []*Leak {
	var leaks []*Leak
	for _, l := range r.byKey {
		leaks = append(leaks, l)
	}
	sort.Slice(leaks, func(i, j int) bool {
		if si, sj := severities[leaks[i].Severity], severities[leaks[j].Severity]; si != sj {
			return si < sj
		}
		return leaks[i].LastSeen.After(leaks[j].LastSeen)
	})
	return leaks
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
// A file in WSL is shown as "Ubuntu:~/.claude/history.jsonl".
func shortPath(home, p string) string {
	if distro, rest := splitWSLPath(p); distro != "" {
		if dir := strings.SplitN(rest, "/", 4); len(dir) > 2 && dir[1] == "home" {
			rest = strings.Join(append([]string{"~"}, dir[3:]...), "/")
		}
		return distro + ":" + rest
	}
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
