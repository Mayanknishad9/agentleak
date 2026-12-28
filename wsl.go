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
func wslLinks(home string) []string {
	var out []string
	for _, a := range adapters {
		for _, raw := range a.Paths {
			for _, p := range expandWSLPath(home, raw) {
				if link := wslLink(home, p); link != "" {
					out = addOnce(out, shortPath(home, link))
				}
			}
		}
	}
	return out
}

func linkNote(links []string) string {
	return "Windows cannot follow the Linux link " + strings.Join(links, ", ")
}

// splitWSLPath splits a Windows path into the distribution it is in and the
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

// wslLimit is the longest time spent on one distribution, including its start:
// reading over \\wsl.localhost takes about 15 ms per file.
var wslLimit = 60 * time.Second

// addWSL scans the WSL distributions into r and notes what was not scanned.
func (r *Report) addWSL(withStopped bool) {
	for _, d := range listDistros() {
		if d.Running || withStopped {
			r.addDistro(d.Name)
		} else {
			r.Notes = append(r.Notes, fmt.Sprintf("WSL distribution %s is stopped and was not scanned. Use --wsl to start and scan it.", d.Name))
		}
	}
}

func deniedNote(name string, denied []string) string {
	return fmt.Sprintf("WSL distribution %s: Windows cannot read %s. If an agent runs as that user, run agentleak there.", name, strings.Join(denied, ", "))
}

func (r *Report) incomplete(name, why string) {
	r.Incomplete = true
	r.Notes = append(r.Notes, fmt.Sprintf("WSL distribution %s: the scan is incomplete, %s. Run agentleak inside it for a full scan.", name, why))
}

// addDistro scans one distribution. A read from a hanging distribution cannot
// be cancelled, so another goroutine reads and hands over every change to r.
// At the limit it is left behind, and what it found so far is kept.
func (r *Report) addDistro(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), wslLimit)
	defer cancel()
	known := map[string]bool{} // from --path
	for _, f := range r.Files {
		known[f.Path] = true
	}
	changes := make(chan func(*Report))
	go func() {
		defer close(changes)
		scanDistro(ctx, name, known, func(change func(*Report)) {
			select {
			case changes <- change:
			case <-ctx.Done():
			}
		})
	}()
	for {
		select {
		case change, ok := <-changes:
			if ok {
				change(r)
				continue
			}
		case <-ctx.Done():
		}
		break
	}
	if ctx.Err() != nil {
		r.incomplete(name, fmt.Sprintf("it reached the limit of %.0f seconds", wslLimit.Seconds()))
	}
}

// scanDistro reads the logs of one distribution until ctx ends. It must not
// touch the report except through send.
func scanDistro(ctx context.Context, name string, known map[string]bool, send func(func(*Report))) {
	homes, denied, err := wslHomes(wslRoot(name))
	if err != nil {
		send(func(r *Report) { r.incomplete(name, "its files could not be opened") })
		return
	}
	if len(denied) > 0 {
		send(func(r *Report) { r.Notes = append(r.Notes, deniedNote(name, denied)) })
	}
	unread := 0
	for _, home := range homes {
		if links := wslLinks(home); links != nil {
			send(func(r *Report) { r.incomplete(name, linkNote(links)) })
		}
		files := discover(func(raw string) []string { return expandWSLPath(home, raw) }, nil, func(p string) {
			if wslLink(home, p) == "" { // already noted
				unread++
			}
		})
		for _, file := range files {
			if ctx.Err() != nil {
				return
			}
			if known[file.Path] {
				continue
			}
			send(func(r *Report) { r.Files = append(r.Files, file) })
			info, err := os.Stat(file.Path)
			if err == nil {
				err = ScanFile(file.Path, func(f Finding) {
					send(func(r *Report) { r.add(file, info.ModTime(), f) })
				})
			}
			if err == nil {
				send(func(r *Report) { r.Scanned++; r.Size += file.Size })
			} else if !errors.Is(err, fs.ErrNotExist) { // the agent may have deleted it
				unread++
			}
		}
	}
	if unread > 0 {
		send(func(r *Report) { r.incomplete(name, fmt.Sprintf("%d file(s) or folder(s) could not be read", unread)) })
	}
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
			if links := wslLinks(home); links != nil {
				fmt.Fprintf(w, "! %s.\n", linkNote(links))
			}
		}
		if len(denied) > 0 {
			fmt.Fprintln(w, "! "+deniedNote(d.Name, denied))
		}
	}
}
