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
 perf/issue-34-concurrent-scan
	return scanReader(path, fh, fn)
}

func scanReader(source string, raw io.Reader, fn func(f Finding)) error {
	r := bufio.NewReaderSize(raw, 1<<20)

	r, err := newLogReader(fh, 0)
	if err != nil {
		return err
	}
 master
	if head, _ := r.Peek(8192); isBinary(head) {
		if isChatDB(source) && bytes.HasPrefix(head, sqliteMagic) {
			return scanChatDB(source, fn)
		}
		return nil
	}
	var prev []byte
	var own, ord []Finding
	hasPrev := false
	cursor := 0
	for {
		line, err := readRecord(r.Reader)
		lineOwn, lineOrd := recordFindings(line)
		if !hasPrev {
			prev, own, ord, hasPrev = line, lineOwn, lineOrd, true
		} else {
			kept, skip := planRecord(prev, own, boundaryFindings(prev, line, ord, lineOrd), cursor)
			for _, f := range kept {
				fn(f)
			}
			prev, own, ord, cursor = line, lineOwn, lineOrd, skip
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			kept, _ := planRecord(prev, own, nil, cursor)
			for _, f := range kept {
				fn(f)
			}
			return err
		}
	}
	kept, _ := planRecord(prev, own, nil, cursor)
	for _, f := range kept {
		fn(f)
	}
	return nil
}

// planRecord decides which findings apply to one record. own are the record's
// findings, cross are wrapped findings that started in the record before it,
// and cursor is how many bytes at the start of rec an earlier finding already
// covered. Findings that start before cursor are dropped. skip is how many
// bytes of the next record the last kept finding covers.
func planRecord(rec []byte, own, cross []Finding, cursor int) (kept []Finding, skip int) {
	fs := dropOverlaps(append(append([]Finding(nil), own...), cross...))
	for _, f := range fs {
		if f.Start < cursor {
			continue
		}
		kept = append(kept, f)
		if f.End > len(rec) {
			skip = f.End - len(rec)
			cursor = len(rec)
			continue
		}
		cursor = f.End
	}
	return kept, skip
}

// recordFindings returns all findings for one record and its ordinary findings.
// An oversized record keeps ordinary detection only. A lone separator at the
// very end of a record has nothing to join to, so it is skipped.
func recordFindings(rec []byte) (all, ordinary []Finding) {
	ordinary = FindLine(rec)
	all = append([]Finding(nil), ordinary...)
	if len(rec) <= maxWrappedSize {
		seps := newlineSeparators(rec)
		if len(seps) > 0 && !(len(seps) == 1 && seps[0][1] == len(rec)) {
			all = append(all, findWrapped(rec, seps, ordinary)...)
		}
	}
	return dropOverlaps(all), ordinary
}

// boundaryFindings returns wrapped findings that cross the boundary between
// two adjacent records. Only the physical newline between them can wrap a
// token here; JSON-escaped wraps inside a record are handled by recordFindings.
// ordinaryA and ordinaryB are the records' FindLine results.
func boundaryFindings(a, b []byte, ordinaryA, ordinaryB []Finding) []Finding {
	if len(a) == 0 || a[len(a)-1] != '\n' || len(a)+len(b) > maxWrappedSize {
		return nil
	}
	joined := make([]byte, 0, len(a)+len(b))
	joined = append(joined, a...)
	joined = append(joined, b...)
	seps := newlineSeparators(joined)
	if len(seps) == 0 {
		return nil
	}
	ordinary := make([]Finding, 0, len(ordinaryA)+len(ordinaryB))
	ordinary = append(ordinary, ordinaryA...)
	for _, f := range ordinaryB {
		f.Start += len(a)
		f.End += len(a)
		ordinary = append(ordinary, f)
	}
	all := findWrapped(joined, seps, ordinary)
	out := all[:0]
	for _, f := range all {
		if f.Start < len(a) && f.End > len(a) {
			out = append(out, f)
		}
	}
	return out
}

// Scan checks every file and groups the findings by secret.
func Scan(files []File) (leaks []*Leak, scanned int, size int64) {
 perf/issue-34-concurrent-scan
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
	leaks, scanned, size, _ = ScanWithErrors(files)
	return leaks, scanned, size
}

// ScanWithErrors checks every file, groups findings by secret, and returns any
// files that could not be read. Files deleted between listing and reading are
// ignored.
func ScanWithErrors(files []File) (leaks []*Leak, scanned int, size int64, readErrs []ReadError) {
	byKey := map[string]*Leak{}
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				readErrs = append(readErrs, ReadError{Path: file.Path, Err: err})
			}
			continue
 master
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
 perf/issue-34-concurrent-scan

		})
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				readErrs = append(readErrs, ReadError{Path: file.Path, Err: err})
			}
			continue
 master
		}
		scanned++
		size += file.Size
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
	return leaks, scanned, size, readErrs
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
