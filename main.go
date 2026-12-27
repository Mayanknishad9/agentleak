// agentleak finds API keys, tokens and private keys that AI coding agents
// saved in their local session logs, and redacts them.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

var version = "dev"

const usage = `agentleak finds secrets that AI coding agents saved in their session logs.

Usage:
  agentleak scan [--json] [--agent ID]... [--path DIR]...  report leaked secrets (read-only)
  agentleak fix  [--yes] [--force] [--agent ID]... [--path DIR]...  redact them in place
  agentleak serve [--addr 127.0.0.1:7777] [--no-open] [--agent ID]... [--path DIR]...  local dashboard in the browser
  agentleak sources                            list the folders it checks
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
	var extra, onlyAgents paths
	fl.Var(&extra, "path", "also scan this file or folder (repeatable)")
	fl.Var(&onlyAgents, "agent", "check only this agent id (repeatable)")
	fl.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fl.Parse(args)

	home, err := os.UserHomeDir()
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "scan":
		os.Exit(runScan(home, extra, onlyAgents, *asJSON))
	case "fix":
		os.Exit(runFix(home, extra, onlyAgents, *yes, *force))
	case "serve":
		os.Exit(runServe(home, extra, onlyAgents, *addr, !*noOpen))
	case "sources":
		for _, a := range adapters {
			for _, p := range a.Paths {
				fmt.Printf("%-12s %s\n", a.Name, p)
			}
		}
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

func runScan(home string, extra, agentIDs []string, asJSON bool) int {
	start := time.Now()
	files, err := DiscoverAgents(home, extra, agentIDs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentleak:", err)
		return 2
	}
	leaks, scanned, size := Scan(files)
	if asJSON {
		for _, l := range leaks {
			for i, f := range l.Files {
				l.Files[i] = shortPath(home, f)
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if leaks == nil {
			leaks = []*Leak{}
		}
		enc.Encode(leaks)
	} else {
		printReport(home, leaks, scanned, size, agentsOf(files), time.Since(start))
	}
	if len(leaks) > 0 {
		return 1
	}
	return 0
}

func printReport(home string, leaks []*Leak, scanned int, size int64, agents string, took time.Duration) {
	fmt.Printf("Scanned %d files (%s) in %s\n%s\n\n", scanned, human(size), took.Round(100*time.Millisecond), agents)
	if len(leaks) == 0 {
		fmt.Println("✓ No secrets found in agent session logs.")
		return
	}
	fmt.Printf("✗ %d secret(s) found in agent session logs\n\n", len(leaks))
	for _, l := range leaks {
		fmt.Printf("  %-28s %-20s %3d× in %d file(s)  %s  last %s\n",
			l.Name, l.Masked, l.Count, len(l.Files), strings.Join(l.Agents, ", "), l.LastSeen.Format("2006-01-02"))
		fmt.Printf("  %-28s %s\n", "", shortPath(home, l.Files[0]))
	}
	fmt.Println(`
What to do:
  1. Rotate every key above: the logs may already be synced, backed up or shared.
  2. Run "agentleak fix" to redact them from the logs.
  3. Keep secrets out of the agent's reach: load them from a secret manager,
     not a .env file in the project.`)
}

func runFix(home string, extra, agentIDs []string, yes, force bool) int {
	files, err := DiscoverAgents(home, extra, agentIDs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentleak:", err)
		return 2
	}
	leaks, _, _ := Scan(files)
	if len(leaks) == 0 {
		fmt.Println("✓ Nothing to redact.")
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
		fmt.Printf("Not redacted: %s: %v.\n", shortPath(home, f), err)
	}
	if len(targets) == 0 {
		return 1
	}
	fmt.Printf("Every secret in %d file(s) will be replaced with [REDACTED:<type>].\n", len(targets))
	fmt.Println("The rest of each file is kept; the change cannot be undone.")
	if !yes {
		fmt.Print("Redact now? [y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			fmt.Println("Nothing changed.")
			return 0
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
			fmt.Printf("  skipped (in use?) %s\n", shortPath(home, f))
			skipped++
			continue
		}
		n, err := RedactFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  failed %s: %v\n", shortPath(home, f), err)
			failed++
			continue
		}
		total += n
	}
	fmt.Printf("✓ Redacted %d occurrence(s).", total)
	if skipped > 0 {
		fmt.Printf(" Skipped %d file(s) written in the last 2 minutes: close the agent and run again, or use --force.", skipped)
	}
	fmt.Println()
	if failed > 0 {
		return 2
	}
	if skipped+len(kept) > 0 {
		return 1 // secrets are still on disk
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
