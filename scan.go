package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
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
	return scanReader(path, fh, fn)
}

func scanReader(source string, raw io.Reader, fn func(f Finding)) error {
	r := bufio.NewReaderSize(raw, 1<<20)
	if head, _ := r.Peek(8192); isBinary(head) {
		if isChatDB(source) && bytes.HasPrefix(head, sqliteMagic) {
			return scanChatDB(source, fn)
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
	type fileResult struct {
		idx      int
		file     File
		modTime  time.Time
		statOK   bool
		findings []Finding
		ok       bool
	}

	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	if workers > 8 {
		workers = 8
	}

	jobs := make(chan int)
	results := make([]fileResult, len(files))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				f := files[idx]
				info, statErr := os.Stat(f.Path)
				var modTime time.Time
				statOK := statErr == nil
				if statOK {
					modTime = info.ModTime()
				}

				var found []Finding
				scanErr := ScanFile(f.Path, func(finding Finding) {
					found = append(found, finding)
				})

				results[idx] = fileResult{
					idx:      idx,
					file:     f,
					modTime:  modTime,
					statOK:   statOK,
					findings: found,
					ok:       statOK && scanErr == nil,
				}
			}
		}()
	}

	for i := range files {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	byKey := map[string]*Leak{}
	for _, res := range results {
		if res.ok {
			scanned++
			size += res.file.Size
		}
		for _, finding := range res.findings {
			key := fingerprint([]byte(finding.Value))
			l := byKey[key]
			if l == nil {
				l = &Leak{
					RuleID:      finding.Rule.ID,
					Name:        finding.Rule.Name,
					Severity:    finding.Rule.Severity,
					Masked:      Mask(finding.Value),
					Fingerprint: key,
				}
				byKey[key] = l
			}
			l.Count++
			l.Agents = addOnce(l.Agents, res.file.Agent)
			l.Files = addOnce(l.Files, res.file.Path)
			if res.statOK && res.modTime.After(l.LastSeen) {
				l.LastSeen = res.modTime
			}
		}
	}

	for _, l := range byKey {
		leaks = append(leaks, l)
	}
	sort.Slice(leaks, func(i, j int) bool {
		if si, sj := severities[leaks[i].Severity], severities[leaks[j].Severity]; si != sj {
			return si < sj
		}
		if !leaks[i].LastSeen.Equal(leaks[j].LastSeen) {
			return leaks[i].LastSeen.After(leaks[j].LastSeen)
		}
		if leaks[i].Fingerprint != leaks[j].Fingerprint {
			return leaks[i].Fingerprint < leaks[j].Fingerprint
		}
		return leaks[i].RuleID < leaks[j].RuleID
	})
	return leaks, scanned, size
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
