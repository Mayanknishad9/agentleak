//go:build !js

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
)

// wslListTimeout limits one call of wsl.exe, which can hang while WSL updates.
const wslListTimeout = 10 * time.Second

// wslDistro is one of the user's WSL distributions. Reading the files of one
// that is not running starts it.
type wslDistro struct {
	Name    string
	Running bool
}

// listDistros is a variable so that tests don't read the real distributions.
var listDistros = findDistros

// findDistros returns the WSL distributions, or nil on other systems and when
// WSL is missing. It does not start any of them.
func findDistros() []wslDistro {
	if runtime.GOOS != "windows" {
		return nil
	}
	all, err := runWSL("-l", "-q")
	if err != nil {
		return nil // not installed, or no distributions
	}
	// Some versions of wsl.exe fail when none is running. All then count as stopped.
	running, _ := runWSL("-l", "-q", "--running")
	return parseDistros(all, running)
}

func runWSL(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wslListTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wsl.exe", args...)
	cmd.WaitDelay = time.Second // a child process may keep the output open
	return cmd.Output()
}

// parseDistros reads the output of "wsl.exe -l -q" and the same with
// --running. A line only in running is a message, not a distribution.
func parseDistros(all, running []byte) []wslDistro {
	up := map[string]bool{}
	for _, name := range wslLines(running) {
		up[name] = true
	}
	var out []wslDistro
	for _, name := range wslLines(all) {
		if strings.HasPrefix(name, "docker-desktop") {
			continue // Docker's own, no user works in it
		}
		out = append(out, wslDistro{Name: name, Running: up[name]})
	}
	return out
}

func wslLines(b []byte) []string {
	var out []string
	for _, line := range strings.Split(decodeWSL(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// decodeWSL decodes the output of wsl.exe: UTF-16LE, or UTF-8 when the user
// set WSL_UTF8=1. Only UTF-16 has NUL bytes, at least in its line ends.
func decodeWSL(b []byte) string {
	if bytes.IndexByte(b, 0) < 0 {
		return strings.TrimPrefix(string(b), "\ufeff")
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimPrefix(string(utf16.Decode(units)), "\ufeff")
}

// wslRoot is the Windows path of a distribution's root folder.
var wslRoot = func(name string) string { return `\\wsl.localhost\` + name }

// wslHomes lists the home folders under a distribution's root folder. Windows
// reads them as the distribution's default user, so the homes of other users
// are often unreadable. Those are returned in denied, as Linux paths.
func wslHomes(root string) (homes, denied []string, err error) {
	if _, err := os.Stat(root); err != nil {
		return nil, nil, err
	}
	candidates := []string{"/root"}
	entries, err := os.ReadDir(filepath.Join(root, "home"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() { // a folder, or a link to one
			candidates = append(candidates, "/home/"+e.Name())
		}
	}
	for _, c := range candidates {
		home := filepath.Join(root, filepath.FromSlash(c))
		if _, err := os.ReadDir(home); err == nil {
			homes = append(homes, home)
		} else if c != "/root" || !errors.Is(err, fs.ErrNotExist) {
			denied = append(denied, c)
		}
	}
	return homes, denied, nil
}

// expandWSLPath is expandPaths for a home in WSL. A path that starts with a
// variable has no place there: the value here is a Windows folder.
func expandWSLPath(home, raw string) []string {
	if !strings.HasPrefix(raw, "~/") {
		return nil
	}
	return []string{expandPath(home, raw)}
}

// wslLink returns the Linux link on the way from home to path, or "". Windows
// lists such a link but cannot follow it, and says the path does not exist.
func wslLink(home, path string) string {
	for p := path; len(p) > len(home); p = filepath.Dir(p) {
		if _, err := os.Stat(p); err == nil {
			return ""
		}
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return ""
}

// wslLinks lists the links that hide an adapter's path in home.
func wslLinks(home string) []ReadError {
	var out []ReadError
	seen := map[string]bool{}
	for _, a := range adapters {
		for _, raw := range a.Paths {
			for _, p := range expandWSLPath(home, raw) {
				if link := wslLink(home, p); link != "" && !seen[link] {
					seen[link] = true
					out = append(out, ReadError{Path: link, Err: errWSLLink})
				}
			}
		}
	}
	return out
}

var errWSLLink = errors.New("Windows cannot follow Linux links. Run agentleak inside WSL to scan it")

// wslLimit is the longest time spent on one distribution, including its start:
// reading over \\wsl.localhost is slow, about 15 ms for one file.
var wslLimit = 60 * time.Second

// Report is the result of scanning everything agentleak checks.
type Report struct {
	Leaks    []*Leak
	Files    []File
	Scanned  int
	Size     int64
	ReadErrs []ReadError // when there are any, the scan is incomplete
	Notes    []string    // what was left out on purpose or belongs to another user
	NewOnly  bool        // Leaks leaves out what the --baseline report lists
}

// scanAll scans the home folder, extra and the WSL distributions. Stopped
// distributions are only scanned with withStopped, because that starts them.
func scanAll(home string, extra []string, withStopped bool) *Report {
	return scanAllSince(home, extra, withStopped, 0)
}

// scanAllSince is scanAll with an optional minimum age filter.
func scanAllSince(home string, extra []string, withStopped bool, since time.Duration) *Report {
	r := &Report{}
	var cutoff time.Time
	if since > 0 {
		cutoff = time.Now().Add(-since)
		r.Notes = append(r.Notes, fmt.Sprintf("Only logs changed in the last %s were checked; older logs were not checked.", sinceLabel(since)))
	}
	r.Files, r.ReadErrs = DiscoverWithErrorsSince(home, extra, cutoff)
	results, _ := scanFiles(context.Background(), r.Files)
	for _, d := range listDistros() {
		if d.Running || withStopped {
			results = append(results, r.scanDistro(d.Name, cutoff)...)
		} else {
			r.Notes = append(r.Notes, fmt.Sprintf("WSL distribution %s is stopped and was not scanned. Use --wsl to start and scan it.", d.Name))
		}
	}
	var errs []ReadError
	r.Leaks, r.Scanned, r.Size, errs = groupResults(results)
	r.ReadErrs = append(r.ReadErrs, errs...)
	return r
}

// scanDistro scans one distribution for at most wslLimit. A read from a
// hanging distribution cannot be cancelled, so it runs in a goroutine that is
// left behind at the limit. The files read until then are kept.
func (r *Report) scanDistro(name string, cutoff time.Time) []fileResult {
	ctx, cancel := context.WithTimeout(context.Background(), wslLimit)
	defer cancel()
	limit := func(what string) {
		r.ReadErrs = append(r.ReadErrs, ReadError{Path: wslRoot(name), Err: fmt.Errorf("reached the limit of %.0f seconds %s. Run agentleak inside WSL for a full scan", wslLimit.Seconds(), what)})
	}
	listed := make(chan wslFiles, 1)
	go func() { listed <- discoverWSL(name, cutoff) }()
	var found wslFiles
	select {
	case found = <-listed:
	case <-ctx.Done():
		limit("while listing its files")
		return nil
	}
	r.ReadErrs = append(r.ReadErrs, found.errs...)
	if len(found.denied) > 0 {
		r.Notes = append(r.Notes, deniedNote(name, found.denied))
	}
	known := map[string]bool{} // from --path
	for _, f := range r.Files {
		known[f.Path] = true
	}
	var files []File
	for _, f := range found.files {
		if !known[f.Path] {
			files = append(files, f)
		}
	}
	r.Files = append(r.Files, files...)
	results, done := scanFiles(ctx, files)
	if done < len(files) {
		limit(fmt.Sprintf("after %d of %d files", done, len(files)))
	}
	return results
}

// wslFiles is what discoverWSL found in one distribution.
type wslFiles struct {
	files  []File
	errs   []ReadError
	denied []string // homes of other users
}

func discoverWSL(name string, cutoff time.Time) wslFiles {
	homes, denied, err := wslHomes(wslRoot(name))
	if err != nil {
		return wslFiles{errs: []ReadError{{Path: wslRoot(name), Err: err}}}
	}
	out := wslFiles{denied: denied}
	for _, home := range homes {
		files, errs := discover(func(raw string) []string { return expandWSLPath(home, raw) }, nil, cutoff)
		out.files = append(out.files, files...)
		out.errs = append(append(out.errs, wslLinks(home)...), errs...)
	}
	return out
}

func deniedNote(name string, denied []string) string {
	return fmt.Sprintf("WSL distribution %s: Windows cannot read %s. If an agent runs as that user, run agentleak there.", name, strings.Join(denied, ", "))
}

// printWSLSources is printSources for the WSL distributions.
func printWSLSources(w io.Writer, withStopped bool) {
	for _, d := range listDistros() {
		if !d.Running && !withStopped {
			fmt.Fprintf(w, "\n! WSL distribution %s is stopped and was not checked. Use --wsl to start and check it.\n", d.Name)
			continue
		}
		homes, denied, err := wslHomes(wslRoot(d.Name))
		if err != nil {
			fmt.Fprintf(w, "\n! WSL distribution %s: its files could not be opened.\n", d.Name)
			continue
		}
		fmt.Fprintf(w, "\nWSL distribution %s\n", d.Name)
		for _, home := range homes {
			printSourceList(w, sources(func(raw string) []string { return expandWSLPath(home, raw) }))
			for _, e := range wslLinks(home) {
				fmt.Fprintf(w, "! %s: %v.\n", shortPath(home, e.Path), e.Err)
			}
		}
		if len(denied) > 0 {
			fmt.Fprintln(w, "! "+deniedNote(d.Name, denied))
		}
	}
}
