//go:build !js

// agentleak finds API keys, tokens and private keys that AI coding agents
// saved in their local session logs, and redacts them.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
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
  agentleak scan [--json] [--since 24h] [--all-files] [--baseline REPORT] [--wsl] [--path DIR]...  report leaked secrets (read-only)
  agentleak fix  [--yes] [--json] [--force] [--wsl] [--path DIR]...  redact them in place
  agentleak serve [--addr 127.0.0.1:7777] [--no-open] [--wsl]  local dashboard in the browser
  agentleak sources [--json] [--wsl]           list the folders it checks and whether they exist
  agentleak rules [--json]                     list the detection rules
  agentleak hook                               used by the Claude Code plugin
  agentleak version

On Windows, running WSL distributions are scanned too. --wsl also starts and
scans stopped ones. Files in WSL are reported but not redacted.

--baseline leaves out the secrets that an earlier "agentleak scan --json" report
lists, so only new ones are shown and count for the exit status.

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
	var baseline *string // nil without the flag, so --baseline "" is still an error
	if cmd == "scan" {   // fix rewrites whole files, so it must reject the flag
		sinceFlag = fl.String("since", "", "only scan files changed in this time, like 24h or 7d")
		fl.Func("baseline", "leave out secrets that this scan --json report lists", func(s string) error {
			baseline = &s
			return nil
		})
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

	if msg := jsonGuard(cmd, *asJSON, *yes); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(2)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "scan":
		os.Exit(runScan(home, extra, *wsl, *asJSON, since, *allFiles, baseline))
	case "fix":
		os.Exit(runFix(home, extra, *wsl, *yes, *force, *asJSON))
	case "serve":
		os.Exit(runServe(home, extra, *wsl, *addr, !*noOpen))
	case "sources":
		runSourcesTo(os.Stdout, os.Stderr, home, *wsl, *asJSON)
	case "rules":
		runRulesTo(os.Stdout, *asJSON)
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

func runScan(home string, extra []string, wsl, asJSON bool, since time.Duration, allFiles bool, baseline *string) int {
	return runScanTo(home, extra, wsl, asJSON, since, allFiles, baseline, os.Stdout, os.Stderr)
}

// loadBaseline returns the fingerprints in a "scan --json" report. Anything but
// a complete report is an error, so that a damaged one never hides a secret.
func loadBaseline(path string) (map[string]bool, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	r, err := newLogReader(fh, 0) // ">" in Windows PowerShell 5.1 writes UTF-16
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	broken := func(err error) (map[string]bool, error) {
		return nil, fmt.Errorf("%s is not a complete \"agentleak scan --json\" report: %w", path, err)
	}
	var leaks []Leak
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\uFEFF")), &leaks); err != nil {
		return broken(err)
	}
	if leaks == nil {
		return broken(errors.New("it has no list of secrets"))
	}
	known := map[string]bool{}
	for i, l := range leaks {
		if sum, err := hex.DecodeString(l.Fingerprint); err != nil || len(sum) != 6 {
			return broken(fmt.Errorf("entry %d has no agentleak fingerprint", i+1))
		}
		known[l.Fingerprint] = true
	}
	return known, nil
}

// jsonGuard rejects --json where a prompt or a server would break the JSON:
// fix needs --yes so it never asks, and serve has no JSON output at all.
func jsonGuard(cmd string, asJSON, yes bool) string {
	if !asJSON {
		return ""
	}
	switch cmd {
	case "fix":
		if !yes {
			return "agentleak fix: --json needs --yes, because the confirmation question would break the JSON"
		}
	case "serve":
		return "agentleak serve: --json is not supported"
	}
	return ""
}

func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

type ruleJSON struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

func runRulesTo(w io.Writer, asJSON bool) {
	if asJSON {
		out := make([]ruleJSON, 0, len(ruleDefs))
		for _, r := range ruleDefs {
			out = append(out, ruleJSON{ID: r.ID, Name: r.Name, Severity: r.Severity})
		}
		printJSON(w, out)
		return
	}
	for _, r := range ruleDefs {
		fmt.Fprintf(w, "%-24s %-9s %s\n", r.ID, r.Severity, r.Name)
	}
}

type sourceJSON struct {
	Agent string `json:"agent"`
	Path  string `json:"path"`
	Found bool   `json:"found"`
}

func runSourcesTo(stdout, stderr io.Writer, home string, wsl, asJSON bool) {
	if asJSON {
		list := Sources(home)
		out := make([]sourceJSON, 0, len(list))
		for _, s := range list {
			out = append(out, sourceJSON{Agent: s.Agent, Path: shortPath(home, s.Path), Found: s.Found})
		}
		printJSON(stdout, out)
		// Standard output holds only JSON, so WSL notes go to standard error.
		printWSLSources(stderr, wsl)
		return
	}
	printSources(stdout, home)
	printWSLSources(stdout, wsl)
}

func runScanTo(home string, extra []string, wsl, asJSON bool, since time.Duration, allFiles bool, baseline *string, stdout, stderr io.Writer) int {
	start := time.Now()
	var known map[string]bool
	if baseline != nil {
		var err error
		if known, err = loadBaseline(*baseline); err != nil {
			fmt.Fprintln(stderr, "agentleak: can't use the baseline:", err)
			return 2
		}
	}
	r := scanAllSince(home, extra, wsl, since)
	if baseline != nil {
		r.leaveOut(known)
	}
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

// leaveOut drops the secrets that a baseline lists and notes how many.
func (r *Report) leaveOut(known map[string]bool) {
	all := len(r.Leaks)
	r.Leaks = slices.DeleteFunc(r.Leaks, func(l *Leak) bool { return known[l.Fingerprint] })
	r.NewOnly = true
	r.Notes = append(r.Notes, fmt.Sprintf("%d secret(s) still on disk were left out, because the baseline lists them.", all-len(r.Leaks)))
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
	kind, none := "", "known "
	if r.NewOnly {
		kind, none = "new ", "new "
	}
	if len(leaks) == 0 {
		if unread > 0 {
			fmt.Fprintf(w, "! The scan is incomplete: the files read hold no %ssecrets, but %d file(s) or folder(s) could not be read (see stderr).\n", none, unread)
		} else {
			fmt.Fprintf(w, "✓ No %ssecrets found in agent session logs.\n", kind)
		}
		printNotes(w, r.Notes)
		return
	}
	fmt.Fprintf(w, "✗ %d %ssecret(s) found in agent session logs\n\n", len(leaks), kind)
	inWSL := false
	for _, l := range leaks {
		fmt.Fprintf(w, "  %-8s  %-28s %-20s %3d× in %d file(s)  %s  last %s\n",
			l.Severity, l.Name, l.Masked, l.Count, len(l.Files), strings.Join(l.Agents, ", "), l.LastSeen.Format("2006-01-02"))
		if l.RotateURL != "" {
			fmt.Fprintf(w, "  %-8s  %-28s Revoke or rotate: %s\n", "", "", l.RotateURL)
		}
		// By default, show the first file and the first in each WSL distribution.
		shown := map[string]bool{}
		hidden := 0
		for i, f := range l.Files {
			distro, _ := splitWSLPath(f)
			if allFiles || i == 0 || distro != "" && !shown[distro] {
				fmt.Fprintf(w, "  %-8s  %-28s %s\n", "", "", shortPath(home, f))
			} else {
				hidden++
			}
			shown[distro] = true
			inWSL = inWSL || distro != ""
		}
		if hidden > 0 {
			fmt.Fprintf(w, "  %-8s  %-28s ... and %d more (--all-files lists them)\n", "", "", hidden)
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

func runFix(home string, extra []string, wsl, yes, force, asJSON bool) int {
	return runFixTo(home, extra, wsl, yes, force, asJSON, os.Stdin, os.Stdout, os.Stderr)
}

// fixFileIssue is one file fix could not redact, with the reason. It never
// holds a secret value.
type fixFileIssue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// fixResult is the `fix --yes --json` document. The lists are always
// present, [] when empty, and sorted by path.
type fixResult struct {
	Redacted    int            `json:"redacted"`
	Skipped     []fixFileIssue `json:"skipped"`
	Failed      []fixFileIssue `json:"failed"`
	NotRedacted []fixFileIssue `json:"not_redacted"`
}

func newFixResult() *fixResult {
	return &fixResult{Skipped: []fixFileIssue{}, Failed: []fixFileIssue{}, NotRedacted: []fixFileIssue{}}
}

// stopContext returns a context that Ctrl+C cancels. Until its stop function is
// called, Ctrl+C no longer ends the program by itself. Tests replace it.
var stopContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// stoppedMessage says how far a redaction got before Ctrl+C.
func stoppedMessage(done, total int) string {
	return fmt.Sprintf("Stopped: finished %d of %d file(s). The others were not changed.", done, total)
}

func runFixTo(home string, extra []string, wsl, yes, force, asJSON bool, stdin io.Reader, stdout, stderr io.Writer) int {
	if msg := jsonGuard("fix", asJSON, yes); msg != "" {
		fmt.Fprintln(stderr, msg)
		return 2
	}
	result := newFixResult()
	// finish emits the JSON document in JSON mode; the exit status is the
	// same either way.
	finish := func(code int) int {
		if asJSON {
			printJSON(stdout, result)
		}
		return code
	}
	r := scanAll(home, extra, wsl)
	leaks, readErrs := r.Leaks, r.ReadErrs
	printReadErrors(stderr, home, readErrs)
	if asJSON {
		printNotes(stderr, r.Notes)
	} else {
		printNotes(stdout, r.Notes)
	}
	if len(leaks) == 0 {
		if len(readErrs) > 0 {
			if !asJSON {
				fmt.Fprintf(stdout, "! Nothing to redact in the files read, but %d file(s) could not be read (see stderr).\n", len(readErrs))
			}
			return finish(2)
		}
		if !asJSON {
			fmt.Fprintln(stdout, "✓ Nothing to redact.")
		}
		return finish(0)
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
	for _, f := range slices.Sorted(maps.Keys(kept)) {
		if asJSON {
			result.NotRedacted = append(result.NotRedacted, fixFileIssue{Path: shortPath(home, f), Reason: kept[f].Error()})
		} else {
			fmt.Fprintf(stdout, "Not redacted: %s: %v.\n", shortPath(home, f), kept[f])
		}
	}
	if len(targets) == 0 {
		return finish(1)
	}
	if !asJSON {
		fmt.Fprintf(stdout, "Every secret in %d file(s) will be replaced with [REDACTED:<type>].\n", len(targets))
		fmt.Fprintln(stdout, "The rest of each file is kept; the change cannot be undone.")
	}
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
	// Only from here: Ctrl+C must still end the scan and the question at once.
	ctx, stop := stopContext()
	defer stop()
	total, done, skipped, failed := 0, 0, 0, 0
	stopped := false
	for i, f := range list {
		if stopped = ctx.Err() != nil; stopped {
			list = list[i:]
			break
		}
		if !force && recentlyWritten(f, now) {
			if asJSON {
				result.Skipped = append(result.Skipped, fixFileIssue{Path: shortPath(home, f), Reason: "written in the last 2 minutes"})
			} else {
				fmt.Fprintf(stdout, "  skipped (in use?) %s\n", shortPath(home, f))
			}
			skipped++
			continue
		}
		n, err := RedactFile(ctx, f)
		if errors.Is(err, context.Canceled) {
			stopped, list = true, list[i:]
			break
		}
		if err != nil {
			if asJSON {
				// Keep paths as ~/... in reasons too, as scan --json does.
				reason := strings.ReplaceAll(err.Error(), f, shortPath(home, f))
				reason = strings.ReplaceAll(reason, home, "~")
				result.Failed = append(result.Failed, fixFileIssue{Path: shortPath(home, f), Reason: reason})
			} else {
				fmt.Fprintf(stderr, "  failed %s: %v\n", shortPath(home, f), err)
			}
			failed++
			continue
		}
		total += n
		done++
	}
	result.Redacted = total
	if stopped {
		for _, f := range list {
			result.Skipped = append(result.Skipped, fixFileIssue{Path: shortPath(home, f), Reason: "stopped before it was redacted"})
		}
		fmt.Fprintln(stderr, stoppedMessage(done, len(targets)))
		if failed > 0 {
			return finish(2)
		}
		return finish(1) // secrets are still on disk
	}
	if !asJSON {
		fmt.Fprintf(stdout, "✓ Redacted %d occurrence(s).", total)
		if skipped > 0 {
			fmt.Fprintf(stdout, " Skipped %d file(s) written in the last 2 minutes: close the agent and run again, or use --force.", skipped)
		}
		if len(readErrs) > 0 {
			fmt.Fprintf(stdout, " Warning: %d file(s) could not be read (see stderr).", len(readErrs))
		}
		fmt.Fprintln(stdout)
	}
	if failed > 0 {
		return finish(2)
	}
	if skipped+len(kept) > 0 {
		return finish(1) // secrets are still on disk
	}
	if len(readErrs) > 0 {
		return finish(2)
	}
	return finish(0)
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
