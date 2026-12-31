//go:build !js

// agentleak finds API keys, tokens and private keys that AI coding agents
// saved in their local session logs, and redacts them.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

// resolveVersion returns the version to print. A release build sets version
// with ldflags; an install from a tagged module carries that version in the
// build info, so fall back to it when the default is still dev.
func resolveVersion(current string, info *debug.BuildInfo) string {
	if current != "dev" {
		return current
	}
	if info == nil {
		return current
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return current
}

const usage = `agentleak finds secrets that AI coding agents saved in their session logs.

Usage:
  agentleak scan [--json] [--since 24h] [--all-files] [--wsl] [--path DIR]...  report leaked secrets (read-only)
  agentleak fix  [--yes] [--force] [--wsl] [--path DIR]...  redact them in place
  agentleak serve [--addr 127.0.0.1:7777] [--no-open] [--wsl]  local dashboard in the browser
  agentleak sources [--wsl]                    list the folders it checks and whether they exist
  agentleak rules                              list the detection rules
  agentleak hook                               used by the Claude Code plugin
  agentleak version

On Windows, running WSL distributions are scanned too. --wsl also starts and
scans stopped ones. Files in WSL are reported but not redacted.

Exit status: 0 nothing found or all redacted, 1 secrets left on disk, 2 error.
`

type paths []string

func (p *paths) String() string     { return strings.Join(*p, ",") }
func (p *paths) Set(v string) error { *p = append(*p, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "hook" {
		os.Exit(runHook(os.Stdin, os.Stdout, hookDir()))
	}
	fl := flag.NewFlagSet(cmd, flag.ExitOnError)
	asJSON := fl.Bool("json", false, "print JSON")
	allFiles := fl.Bool("all-files", false, "list every file in the scan report")
	yes := fl.Bool("yes", false, "redact without asking")
	force := fl.Bool("force", false, "also rewrite files written in the last 2 minutes")
	addr := fl.String("addr", "127.0.0.1:7777", "dashboard address (loopback only)")
	noOpen := fl.Bool("no-open", false, "don't open the browser")
	wsl := fl.Bool("wsl", false, "also start and scan stopped WSL distributions")
	var extra paths
	fl.Var(&extra, "path", "also scan this file or folder (repeatable)")
	var sinceFlag *string
	if cmd == "scan" {
		sinceFlag = fl.String("since", "", "only scan files changed in this time, like 24h or 7d")
	}
	fl.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fl.Parse(args)

	if msg := leftoverError(cmd, fl.Args()); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(2)
	}
	var since time.Duration
	if sinceFlag != nil {
		set := false
		fl.Visit(func(f *flag.Flag) { set = set || f.Name == "since" })
		if set {
			var err error
			if since, err = parseSince(*sinceFlag); err != nil {
				fatal(err)
			}
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "scan":
		os.Exit(runScan(home, extra, *wsl, *asJSON, since, *allFiles))
	case "fix":
		os.Exit(runFix(home, extra, *wsl, *yes, *force))
	case "serve":
		os.Exit(runServe(home, extra, *wsl, *addr, !*noOpen))
	case "sources":
		printSources(os.Stdout, home)
		printWSLSources(os.Stdout, *wsl)
	case "rules":
		for _, r := range ruleDefs {
			fmt.Printf("%-24s %-9s %s\n", r.ID, r.Severity, r.Name)
		}
	case "version", "--version", "-v":
		info, _ := debug.ReadBuildInfo()
		fmt.Println("agentleak", resolveVersion(version, info))
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

func leftoverError(cmd string, rest []string) string {
	if len(rest) == 0 {
		return ""
	}
	msg := fmt.Sprintf("agentleak %s: unknown argument %q", cmd, rest[0])
	switch cmd {
	case "scan", "fix", "serve":
		return msg + " (to scan a file or folder, use --path)"
	case "sources", "rules":
		return msg
	}
	return ""
}

func parseSince(s string) (time.Duration, error) {
	const (
		maxDuration = time.Duration(1<<63 - 1)
		day         = 24 * time.Hour
		maxDays     = int64(maxDuration / day)
	)
	bad := fmt.Errorf("invalid --since %q: use a duration like 24h or 7d", s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil {
			return 0, bad
		}
		if n <= 0 {
			return 0, fmt.Errorf("--since must be positive, got %q", s)
		}
		if n > maxDays {
			return 0, fmt.Errorf("--since %q is too large (maximum %dd)", s, maxDays)
		}
		return time.Duration(n) * day, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, bad
	}
	if d <= 0 {
		return 0, fmt.Errorf("--since must be positive, got %q", s)
	}
	return d, nil
}

func sinceLabel(d time.Duration) string {
	if d%(24*time.Hour) == 0 && d != 24*time.Hour {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return d.String()
}

func runScan(home string, extra []string, wsl, asJSON bool, since time.Duration, allFiles bool) int {
	return runScanTo(home, extra, wsl, asJSON, since, allFiles, os.Stdout, os.Stderr)
}

func runScanTo(home string, extra []string, wsl, asJSON bool, since time.Duration, allFiles bool, stdout, stderr io.Writer) int {
	start := time.Now()
	r := scanAllSince(home, extra, wsl, since)
	leaks, readErrs := r.Leaks, r.ReadErrs
	printReadErrors(stderr, home, readErrs)
	if asJSON {
		for _, l := range leaks {
			for i, f := range l.Files {
				l.Files[i] = shortPath(home, f)
			}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if leaks == nil {
			leaks = []*Leak{}
		}
		enc.Encode(leaks)
		printNotes(stderr, r.Notes)
	} else {
		printReportTo(stdout, home, r, time.Since(start), allFiles)
	}
	if len(leaks) > 0 {
		return 1
	}
	if len(readErrs) > 0 {
		return 2
	}
	return 0
}

func printReadErrors(w io.Writer, home string, errs []ReadError) {
	for _, e := range errs {
		fmt.Fprintf(w, "agentleak: could not read %s: %v\n", shortPath(home, e.Path), e.Err)
	}
}

func printNotes(w io.Writer, notes []string) {
	for _, n := range notes {
		fmt.Fprintln(w, "!", n)
	}
}

func printReportTo(w io.Writer, home string, r *Report, took time.Duration, allFiles bool) {
	leaks, unread := r.Leaks, len(r.ReadErrs)
	fmt.Fprintf(w, "Scanned %d files (%s) in %s\n%s\n\n", r.Scanned, human(r.Size), took.Round(100*time.Millisecond), agentsOf(r.Files))
	if len(leaks) == 0 {
		if unread > 0 {
			fmt.Fprintf(w, "! The scan is incomplete: the files read hold no known secrets, but %d file(s) or folder(s) could not be read (see stderr).\n", unread)
		} else {
			fmt.Fprintln(w, "✓ No secrets found in agent session logs.")
		}
		printNotes(w, r.Notes)
		return
	}
	fmt.Fprintf(w, "✗ %d secret(s) found in agent session logs\n\n", len(leaks))
	inWSL := false
	for _, l := range leaks {
		fmt.Fprintf(w, "  %-28s %-20s %3d× in %d file(s)  %s  last %s\n",
			l.Name, l.Masked, l.Count, len(l.Files), strings.Join(l.Agents, ", "), l.LastSeen.Format("2006-01-02"))
		// By default, show the first file and the first in each WSL distribution.
		shown := map[string]bool{}
		hidden := 0
		for i, f := range l.Files {
			distro, _ := splitWSLPath(f)
			if allFiles || i == 0 || distro != "" && !shown[distro] {
				fmt.Fprintf(w, "  %-28s %s\n", "", shortPath(home, f))
			} else {
				hidden++
			}
			shown[distro] = true
			inWSL = inWSL || distro != ""
		}
		if hidden > 0 {
			fmt.Fprintf(w, "  %-28s ... and %d more (--all-files lists them)\n", "", hidden)
		}
	}
	if unread > 0 {
		fmt.Fprintf(w, "\n! The scan is incomplete: %d file(s) or folder(s) could not be read (see stderr).\n", unread)
	}
	if len(r.Notes) > 0 {
		fmt.Fprintln(w)
		printNotes(w, r.Notes)
	}
	fmt.Fprintln(w, `
What to do:
  1. Rotate every key above: the logs may already be synced, backed up or shared.
  2. Run "agentleak fix" to redact them from the logs.
  3. Keep secrets out of the agent's reach: load them from a secret manager,
     not a .env file in the project.`)
	if inWSL {
		fmt.Fprintln(w, "\nFiles in WSL are not redacted from Windows: run \"agentleak fix\" inside the distribution.")
	}
}

func runFix(home string, extra []string, wsl, yes, force bool) int {
	return runFixTo(home, extra, wsl, yes, force, os.Stdin, os.Stdout, os.Stderr)
}

func runFixTo(home string, extra []string, wsl, yes, force bool, stdin io.Reader, stdout, stderr io.Writer) int {
	r := scanAll(home, extra, wsl)
	leaks, readErrs := r.Leaks, r.ReadErrs
	printReadErrors(stderr, home, readErrs)
	printNotes(stdout, r.Notes)
	if len(leaks) == 0 {
		if len(readErrs) > 0 {
			fmt.Fprintf(stdout, "! Nothing to redact in the files read, but %d file(s) could not be read (see stderr).\n", len(readErrs))
			return 2
		}
		fmt.Fprintln(stdout, "✓ Nothing to redact.")
		return 0
	}
	targets, kept := map[string]bool{}, map[string]error{}
	for _, l := range leaks {
		for _, f := range l.Files {
			if err := reportOnly(f); err != nil {
				kept[f] = err
				continue
			}
			targets[f] = true
		}
	}
	for f, err := range kept {
		fmt.Fprintf(stdout, "Not redacted: %s: %v.\n", shortPath(home, f), err)
	}
	if len(targets) == 0 {
		return 1
	}
	fmt.Fprintf(stdout, "Every secret in %d file(s) will be replaced with [REDACTED:<type>].\n", len(targets))
	fmt.Fprintln(stdout, "The rest of each file is kept; the change cannot be undone.")
	if !yes {
		fmt.Fprint(stdout, "Redact now? [y/N] ")
		var ans string
		fmt.Fscanln(stdin, &ans)
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			if a == "" {
				fmt.Fprintln(stdout, "No answer; nothing changed. Use --yes to redact without confirmation.")
			} else {
				fmt.Fprintln(stdout, "Nothing changed.")
			}
			return 1
		}
	}
	now := time.Now()
	list := make([]string, 0, len(targets))
	for f := range targets {
		list = append(list, f)
	}
	sort.Strings(list)
	total, skipped, failed := 0, 0, 0
	for _, f := range list {
		if !force && recentlyWritten(f, now) {
			fmt.Fprintf(stdout, "  skipped (in use?) %s\n", shortPath(home, f))
			skipped++
			continue
		}
		n, err := RedactFile(f)
		if err != nil {
			fmt.Fprintf(stderr, "  failed %s: %v\n", shortPath(home, f), err)
			failed++
			continue
		}
		total += n
	}
	fmt.Fprintf(stdout, "✓ Redacted %d occurrence(s).", total)
	if skipped > 0 {
		fmt.Fprintf(stdout, " Skipped %d file(s) written in the last 2 minutes: close the agent and run again, or use --force.", skipped)
	}
	if len(readErrs) > 0 {
		fmt.Fprintf(stdout, " Warning: %d file(s) could not be read (see stderr).", len(readErrs))
	}
	fmt.Fprintln(stdout)
	if failed > 0 {
		return 2
	}
	if skipped+len(kept) > 0 {
		return 1 // secrets are still on disk
	}
	if len(readErrs) > 0 {
		return 2
	}
	return 0
}

// agentsOf names the agents whose folders exist, with their file counts.
func agentsOf(files []File) string {
	count := map[string]int{}
	var order []string
	for _, f := range files {
		if count[f.Agent] == 0 {
			order = append(order, f.Agent)
		}
		count[f.Agent]++
	}
	if len(order) == 0 {
		return "no agent folders"
	}
	parts := make([]string, len(order))
	for i, a := range order {
		parts[i] = fmt.Sprintf("%s (%d)", a, count[a])
	}
	return strings.Join(parts, ", ")
}

func printSources(w io.Writer, home string) { printSourceList(w, Sources(home)) }

func printSourceList(w io.Writer, list []Source) {
	for _, s := range list {
		status := "not found"
		if s.Found {
			status = "found"
		}
		fmt.Fprintf(w, "%-12s %-9s %s\n", s.Agent, status, s.Path)
	}
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "agentleak:", err)
	os.Exit(2)
}
