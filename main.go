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
	"sort"
	"strings"
	"time"
)

var version = "dev"

const usage = `agentleak finds secrets that AI coding agents saved in their session logs.

Usage:
  agentleak scan [--json] [--path DIR]...      report leaked secrets (read-only)
  agentleak fix  [--yes] [--force] [--path DIR]...  redact them in place
  agentleak serve [--addr 127.0.0.1:7777] [--no-open]  local dashboard in the browser
  agentleak sources                            list the folders it checks and whether they exist
  agentleak rules                              list the detection rules
  agentleak hook                               used by the Claude Code plugin
  agentleak version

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
	yes := fl.Bool("yes", false, "redact without asking")
	force := fl.Bool("force", false, "also rewrite files written in the last 2 minutes")
	addr := fl.String("addr", "127.0.0.1:7777", "dashboard address (loopback only)")
	noOpen := fl.Bool("no-open", false, "don't open the browser")
	var extra paths
	fl.Var(&extra, "path", "also scan this file or folder (repeatable)")
	fl.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fl.Parse(args)

	if msg := leftoverError(cmd, fl.Args()); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(2)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "scan":
		os.Exit(runScan(home, extra, *asJSON))
	case "fix":
		os.Exit(runFix(home, extra, *yes, *force))
	case "serve":
		os.Exit(runServe(home, extra, *addr, !*noOpen))
	case "sources":
		printSources(os.Stdout, home)
	case "rules":
		for _, r := range ruleDefs {
			fmt.Printf("%-24s %-9s %s\n", r.ID, r.Severity, r.Name)
		}
	case "version", "--version", "-v":
		fmt.Println("agentleak", version)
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

func runScan(home string, extra []string, asJSON bool) int {
	return runScanTo(home, extra, asJSON, os.Stdout, os.Stderr)
}

func runScanTo(home string, extra []string, asJSON bool, stdout, stderr io.Writer) int {
	start := time.Now()
	files, discErrs := DiscoverWithErrors(home, extra)
	leaks, scanned, size, scanErrs := ScanWithErrors(files)
	readErrs := append(discErrs, scanErrs...)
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
	} else {
		printReportTo(stdout, home, leaks, scanned, size, len(readErrs), agentsOf(files), time.Since(start))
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

func printReportTo(w io.Writer, home string, leaks []*Leak, scanned int, size int64, unread int, agents string, took time.Duration) {
	fmt.Fprintf(w, "Scanned %d files (%s) in %s\n%s\n\n", scanned, human(size), took.Round(100*time.Millisecond), agents)
	if len(leaks) == 0 {
		if unread > 0 {
			fmt.Fprintf(w, "! No secrets found in the files read, but %d file(s) could not be read (see stderr).\n", unread)
			return
		}
		fmt.Fprintln(w, "✓ No secrets found in agent session logs.")
		return
	}
	fmt.Fprintf(w, "✗ %d secret(s) found in agent session logs\n\n", len(leaks))
	for _, l := range leaks {
		fmt.Fprintf(w, "  %-28s %-20s %3d× in %d file(s)  %s  last %s\n",
			l.Name, l.Masked, l.Count, len(l.Files), strings.Join(l.Agents, ", "), l.LastSeen.Format("2006-01-02"))
		fmt.Fprintf(w, "  %-28s %s\n", "", shortPath(home, l.Files[0]))
	}
	if unread > 0 {
		fmt.Fprintf(w, "\n! Warning: %d file(s) could not be read (see stderr).\n", unread)
	}
	fmt.Fprintln(w, `
What to do:
  1. Rotate every key above: the logs may already be synced, backed up or shared.
  2. Run "agentleak fix" to redact them from the logs.
  3. Keep secrets out of the agent's reach: load them from a secret manager,
     not a .env file in the project.`)
}

func runFix(home string, extra []string, yes, force bool) int {
	return runFixTo(home, extra, yes, force, os.Stdin, os.Stdout, os.Stderr)
}

func runFixTo(home string, extra []string, yes, force bool, stdin io.Reader, stdout, stderr io.Writer) int {
	files, discErrs := DiscoverWithErrors(home, extra)
	leaks, _, _, scanErrs := ScanWithErrors(files)
	readErrs := append(discErrs, scanErrs...)
	printReadErrors(stderr, home, readErrs)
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

func printSources(w io.Writer, home string) {
	for _, s := range Sources(home) {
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
