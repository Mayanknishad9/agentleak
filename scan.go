package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Leak is one distinct secret and everywhere it was found.
type Leak struct {
	RuleID      string    `json:"rule"`
	Name        string    `json:"name"`
	Severity    string    `json:"severity"`
	RotateURL   string    `json:"rotate_url,omitempty"`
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
	return scanReader(path, r.Reader, fn)
}

func scanReader(source string, r *bufio.Reader, fn func(f Finding)) error {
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
		line, err := readRecord(r)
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
	leaks, scanned, size, _ = ScanWithErrors(files)
	return leaks, scanned, size
}

// ScanWithErrors checks every file, groups findings by secret, and returns any
// files that could not be read in deterministic file-index order. Files deleted
// between listing and reading are ignored.
func ScanWithErrors(files []File) (leaks []*Leak, scanned int, size int64, readErrs []ReadError) {
	results, _ := scanFiles(context.Background(), files)
	return groupResults(results)
}

type fileResult struct {
	idx      int
	file     File
	modTime  time.Time
	statOK   bool
	statErr  error
	findings []Finding
	scanErr  error
}

// scanFiles reads the files in parallel until ctx ends, and returns the results
// in the order of files and how many were read. The others are left empty.
func scanFiles(ctx context.Context, files []File) (results []fileResult, done int) {
	jobs := make(chan int, len(files))
	for i := range files {
		jobs <- i
	}
	close(jobs)
	// Room for every result: a worker that is still reading when ctx ends is
	// left behind and must not block.
	finished := make(chan fileResult, len(files))
	for range min(runtime.NumCPU(), 8) {
		go func() {
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				res := scanOne(files[idx])
				res.idx = idx
				finished <- res
			}
		}()
	}
	results = make([]fileResult, len(files))
	for done < len(files) {
		select {
		case res := <-finished:
			results[res.idx] = res
			done++
		case <-ctx.Done():
			return results, done
		}
	}
	return results, done
}

func scanOne(f File) fileResult {
	res := fileResult{file: f}
	info, err := os.Stat(f.Path)
	if err != nil {
		res.statErr = err
		return res
	}
	res.statOK, res.modTime = true, info.ModTime()
	res.scanErr = ScanFile(f.Path, func(finding Finding) {
		res.findings = append(res.findings, finding)
	})
	return res
}

// groupResults groups the findings by secret and lists the files that could
// not be read.
func groupResults(results []fileResult) (leaks []*Leak, scanned int, size int64, readErrs []ReadError) {
	byKey := map[string]*Leak{}
	for _, res := range results {
		if !res.statOK {
			if res.statErr != nil && !errors.Is(res.statErr, os.ErrNotExist) {
				readErrs = append(readErrs, ReadError{Path: res.file.Path, Err: res.statErr})
			}
			continue
		}
		for _, f := range res.findings {
			key := fingerprint([]byte(f.Value))
			l := byKey[key]
			if l == nil {
				l = &Leak{
					RuleID:      f.Rule.ID,
					Name:        f.Rule.Name,
					Severity:    f.Rule.Severity,
					RotateURL:   f.Rule.RotateURL,
					Masked:      Mask(f.Value),
					Fingerprint: key,
				}
				byKey[key] = l
			}
			l.Count++
			l.Agents = addOnce(l.Agents, res.file.Agent)
			l.Files = addOnce(l.Files, res.file.Path)
			if res.modTime.After(l.LastSeen) {
				l.LastSeen = res.modTime
			}
		}
		if res.scanErr != nil {
			if !errors.Is(res.scanErr, os.ErrNotExist) {
				readErrs = append(readErrs, ReadError{Path: res.file.Path, Err: res.scanErr})
			}
			continue
		}
		scanned++
		size += res.file.Size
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

// splitWSLPath splits a Windows path into the WSL distribution it is in and the
// path there: "Ubuntu" and "/home/ana". The distribution is "" for other paths.
func splitWSLPath(path string) (distro, rest string) {
	parts := strings.SplitN(strings.ReplaceAll(path, `\`, "/"), "/", 5)
	if len(parts) < 4 || parts[0] != "" || parts[1] != "" {
		return "", ""
	}
	if host := strings.ToLower(parts[2]); host != "wsl.localhost" && host != "wsl$" {
		return "", ""
	}
	return parts[3], "/" + strings.Join(parts[4:], "")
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
