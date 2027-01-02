<div align="center">

# agentleak

**Find the API keys and passwords your AI coding agent saved to disk, and redact them.**

[![CI](https://img.shields.io/github/actions/workflow/status/Mayanknishad9/agentleak/ci.yml?branch=master&label=CI)](https://github.com/Mayanknishad9/agentleak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Mayanknishad9/agentleak)](https://github.com/Mayanknishad9/agentleak/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/Mayanknishad9/agentleak)](go.mod)
[![License](https://img.shields.io/github/license/Mayanknishad9/agentleak)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-informational)

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/dashboard.png">
  <img src="docs/demo.gif" alt="The agentleak dashboard lists six leaked secrets. Opening a GitHub token shows the three log files that hold it, and one button redacts all three copies." width="880">
</picture>

<sub>Demo data. Every value shown is fake.</sub>

</div>

## Why

Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI and other coding agents save a full transcript of every session in your home folder, including the output of every command they run. When an agent runs `cat .env`, `printenv` or `kubectl config view --raw`, or prints a connection string while debugging, that secret ends up in a plain-text log:

- outside every repository, so `.gitignore`, pre-commit hooks and repository secret scanners never see it;
- inside a home folder that gets synced (OneDrive, iCloud, Dropbox), backed up, copied to new laptops and zipped into bug reports.

agentleak scans those logs, shows which secrets leaked, where and when, and redacts them in place. The first run on the author's own machine found a real database password repeated 16 times in old Claude Code sessions.

## Try it in your browser

**[mayanknishad9.github.io/agentleak](https://mayanknishad9.github.io/agentleak/)** scans a log folder with nothing to install. The scanner runs inside the page and your files are not uploaded: load it, turn off your internet, and it still works. Install the command line version to redact what it finds and to check chat databases.

## Install

| Platform | Command |
|---|---|
| Windows ([Scoop](https://scoop.sh)) | `scoop bucket add mayank https://github.com/Mayanknishad9/scoop-bucket` then `scoop install agentleak` |
| macOS and Linux ([Homebrew](https://brew.sh)) | `brew install Mayanknishad9/tap/agentleak` |
| Any, with Go 1.25+ | `go install github.com/Mayanknishad9/agentleak@latest` |

Prebuilt binaries for Windows, macOS and Linux (amd64 and arm64) are on the [releases page](https://github.com/Mayanknishad9/agentleak/releases/latest). Each is a single file with no dependencies. Verify a download against `checksums.txt`:

```sh
sha256sum --ignore-missing -c checksums.txt          # Linux
shasum -a 256 --ignore-missing -c checksums.txt      # macOS
```

```powershell
(Get-FileHash .\agentleak_windows_amd64.exe -Algorithm SHA256).Hash.ToLower()   # compare with checksums.txt
```

## Quick start

```sh
agentleak scan     # read-only report; exit code 1 if anything is found
agentleak serve    # the same report as a local dashboard in your browser
agentleak fix      # redact every finding, after a confirmation
```

```text
$ agentleak scan
Scanned 56 files (9 MB) in 100ms
Claude Code (14), Codex (14), Copilot CLI (14), Gemini CLI (14)

✗ 7 secret(s) found in agent session logs

  critical  Stripe live key              sk_liv…51Hx            1× in 1 file(s)  Codex  last 2026-12-16
                                         ~/.codex/sessions/2026/12/session-02.jsonl
  critical  AWS access key ID            AKIAQW…DFGH            1× in 1 file(s)  Codex  last 2026-12-05
                                         ~/.codex/sessions/2026/12/session-00.jsonl
  high      GitHub token                 ghp_Q7…Q7r9            3× in 3 file(s)  Claude Code, Codex  last 2026-12-10
                                         ~/.claude/projects/-home-dev-shop/session-00.jsonl
  high      Database URL with password   Pg… (10 chars)         1× in 1 file(s)  Claude Code  last 2026-11-08
                                         ~/.claude/projects/-home-dev-shop/session-01.jsonl
  ...

What to do:
  1. Rotate every key above: the logs may already be synced, backed up or shared.
  2. Run "agentleak fix" to redact them from the logs.
  3. Keep secrets out of the agent's reach: load them from a secret manager,
     not a .env file in the project.
```

Rotate the key with its provider first. Redacting a log removes the copy on disk; it doesn't revoke the key.

## Claude Code plugin

The plugin tells you when a secret lands in the log of the session you are in, right after the turn that saved it. Install agentleak 0.4.0 or later first, then run this inside Claude Code:

```text
/plugin install agentleak --marketplace Mayanknishad9/agentleak
```

Or from your terminal:

```sh
claude plugin marketplace add Mayanknishad9/agentleak
claude plugin install agentleak@agentleak
```

On Claude Code before 2.1.275, run `/plugin marketplace add Mayanknishad9/agentleak` and then `/plugin install agentleak@agentleak`. Start a new session afterwards.

```text
Stop says: agentleak: 1 secret(s) saved in this session's log: GitHub token ghp_A1…A1b2.
Rotate them, then close the session and run "agentleak fix".
```

- It runs on your machine, uses no model tokens and sends nothing anywhere. The warning is shown to you, not to Claude.
- It warns once per secret, and again if you resume a session that still holds one.
- It reads what each turn added to the log, not the whole log again.
- It only warns. It doesn't stop Claude from reading a secret, and it doesn't redact anything.
- If agentleak is missing or too old, you see an error when the session starts.

## Commands

| Command | What it does |
|---|---|
| `agentleak scan` | Read-only report. Exits 1 when secrets are found, so it works in scripts and scheduled jobs. |
| `agentleak scan --json` | The report as JSON: masked values, severity, agents, files, a SHA-256 fingerprint to compare runs. |
| `agentleak scan --since 24h` | Only checks logs changed in that time (`24h`, `7d`). The report says older logs were not checked. |
| `agentleak scan --all-files` | Show every file path where each secret was found in the text report. |
| `agentleak scan --baseline report.json` | Reports only the secrets that an earlier `scan --json` report doesn't list. See [Only new secrets](#only-new-secrets). |
| `agentleak fix` | Redacts every finding in place after a confirmation. `--yes` skips the prompt; `--force` includes files written in the last 2 minutes. |
| `agentleak fix --yes --json` | Redacts and prints one JSON object: `redacted` count plus `skipped`, `failed` and `not_redacted` lists of `{path, reason}` (paths as `~/...`, lists `[]` when empty). `fix --json` without `--yes` stops with exit status 2. |
| `agentleak serve` | Starts the dashboard on `127.0.0.1:7777` and opens it. `--addr` picks another loopback address; `--no-open` doesn't open a browser. `serve --json` stops with exit status 2. |
| `agentleak sources` | Lists the real paths it checks, including folders moved with `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `CONTINUE_GLOBAL_DIR`, `COPILOT_HOME`, `GEMINI_CLI_HOME`, `GROK_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME` or `XDG_STATE_HOME`, and marks each as `found` or `not found`. |
| `agentleak sources --json` | The checked paths as a JSON array of `{agent, path, found}`, with paths under the home folder shown as `~/...`. |
| `agentleak rules` | Lists the detection rules and their severity. |
| `agentleak rules --json` | The detection rules as a JSON array of `{id, name, severity}`. |
| `agentleak hook` | Used by the Claude Code plugin. Reads a hook event on standard input. |
| `agentleak version` | Prints the version. |

`--path DIR` adds another file or folder to `scan`, `fix` and `serve`, for example a project's `.aider.chat.history.md`. Repeat it for more.

`--wsl` makes `scan`, `fix`, `serve` and `sources` also start and check stopped WSL distributions. See [WSL](#wsl).

Exit status: `0` nothing found or everything redacted, `1` secrets are still on disk (including when some files could not be read, or when `fix` skipped a file), `2` error (including a missing `--path`, or unreadable files when no secrets were found). With `--baseline`, only new secrets count for `1`, and a missing or broken baseline is `2`.

### Only new secrets

A daily scan repeats the same old findings. Save a report once, then compare with it:

```sh
agentleak scan --json > report.json        # the baseline
agentleak scan --baseline report.json      # exit code 1 only for new secrets
```

- The report says how many secrets the baseline left out. They are still on disk. With `--json`, that message goes to standard error.
- A secret is matched by its fingerprint, so one that is in the baseline stays left out when it shows up in more logs. Save a new baseline after `fix`, or the same secret stays hidden if it leaks again.
- Save the baseline with a full `scan --json`. A report made with `--baseline` lists only the new secrets.

## What it checks

**Agents.** Each agent is one file in [`adapters/`](adapters):

| Agent | Folders |
|---|---|
| Claude Code | `~/.claude/projects`, `history.jsonl`, `paste-cache`, `file-history`, `shell-snapshots`, `todos`, `debug`, `plans` |
| Codex | `~/.codex/sessions`, `archived_sessions`, `history.jsonl`, `log`, and the chat database (`thread_history_*.sqlite`) |
| Copilot CLI | `~/.copilot/session-state`, `history-session-state`, `logs` |
| Copilot Chat (VS Code, Insiders) | `chatSessions` in each `workspaceStorage` folder, and `globalStorage/emptyWindowChatSessions` |
| Gemini CLI | `~/.gemini/tmp` |
| Qwen Code | `~/.qwen/projects`, `~/.qwen/tmp`, `~/.qwen/debug` |
| Grok CLI | `~/.grok/sessions`, `~/.grok/logs` |
| Goose | `~/.local/share/goose/sessions`, `~/.config/goose/history.txt`, `~/.local/state/goose/history.txt`, `~/.local/state/goose/logs`, and the chat database (`sessions.db`) |
| Cline / Roo | `~/.cline/data/sessions`, `~/.cline/data/tasks`, and the `tasks` folders in VS Code's `globalStorage` for `saoudrizwan.claude-dev` and `rooveterinaryinc.roo-cline` |
| Continue | `~/.continue/sessions`, `logs`, `dev_data`, `input_history.json` |
| opencode | `~/.local/share/opencode/storage`, and the chat database (`opencode*.db`) |
| Kilo Code CLI | `~/.local/share/kilo/log` and the chat database (`~/.local/share/kilo/kilo.db`) |
| Aider | `~/.aider.chat.history.md` |
| Cursor | `~/.cursor/projects`, and the chat databases (`state.vscdb`) in Cursor's `globalStorage` and `workspaceStorage` |

The agents' own login files (`auth.json`, `.credentials.json`, `oauth_creds.json`, `secrets.yaml`) are skipped: the agent needs them to run.

**Secrets.** Each type is one file in [`rules/`](rules), with its severity and its own test examples. Today: private keys (PEM, split across real or JSON-escaped newlines), AWS access key IDs and secret access keys, GitHub classic and fine-grained tokens, GitLab tokens, Anthropic, OpenAI, xAI, Groq and Google API keys, Google OAuth client secrets, Slack tokens and webhooks, Stripe live keys, OpenRouter, Linear and Postman API keys, Shopify access tokens and app secrets, Hugging Face, npm, PyPI, RubyGems, Docker Hub, DigitalOcean and SendGrid tokens, Supabase personal access tokens and secret keys (not publishable keys), HashiCorp Vault service and batch tokens, Azure storage account keys, Databricks personal access tokens, Notion integration tokens, Atlassian (Jira and Confluence) API tokens, Airtable  personal  access  tokens,  Telegram and Discord bot tokens, Twilio API key SIDs (identifiers) and account auth tokens, kubeconfig client keys and bearer tokens, and passwords in PostgreSQL, MySQL, MariaDB, MongoDB, Redis and AMQP URLs, including forms such as `rediss://` and `postgresql+psycopg2://`.

**Line wraps.** `scan` also finds a fixed-prefix token split by one line wrap: a real LF or CRLF between two lines, or a JSON-escaped `\n` inside one line. A token that already matches is not joined to the next word. A wrapped token is redacted as one span, and a JSON line stays valid. Removing a real newline inside a token reduces the physical line count by one.

**Encoded secrets.** `scan` also finds a secret inside a base64 string: text that a fixed-prefix token rule matches after decoding, such as `kubectl get secret -o yaml` output or a Basic auth header. Both the standard alphabet (`+`, `/`) and the URL-safe alphabet (`-`, `_`) work, with or without padding. Decoding stops after one level. A candidate up to 64 KiB (65536 bytes) is read; a longer one is skipped whole, so a fragment of it is never reported. The report names the decoded rule and masks its value like any other finding. `fix` replaces the whole encoded string with `[REDACTED:<rule>]`, so a JSON line stays valid. `scan`, `fix` and the Claude Code plugin all use this.

**Rotation guidance.** Provider-specific rules include an optional `rotate_url`: the text report prints the provider's revocation or rotation guide, `scan --json` includes it when present, and the local dashboard links to it under **What to do**. Generic findings (private keys, database passwords and kubeconfig credentials) have no provider link. Follow your provider's instructions for the particular credential type; redacting a log does not revoke a key. See the [provider guide sources](docs/rotation-links.md).

**Accuracy.** Rules favour precision. Placeholders such as `your-key-here`, `example`, `xxxx` and `<token>` are ignored, and a key glued to other text doesn't match. On the author's 318 MB of real logs, every other string that looked like a key prefix (base64 image data containing `AKIA`, documentation placeholders, the rules' own source) was left alone.

## WSL

On Windows, agentleak also checks the agents' folders in your WSL distributions, in `/root` and every folder in `/home`. The report shows where a file is, for example `Ubuntu-24.04:~/.claude/history.jsonl`. Without WSL, nothing changes.

- Only running distributions are scanned. The report names the stopped ones; `--wsl` starts and scans them too.
- Each distribution gets 60 seconds, including its start. After that the report says the scan is incomplete. Reading WSL files from Windows is slow, so run agentleak inside the distribution if you have thousands of logs.
- `fix` doesn't redact files in WSL, because replacing them from Windows would change their Linux owner and permissions. Run `agentleak fix` inside the distribution.
- Windows reads the files as the distribution's default user. The report names the home folders that user can't open.
- Windows can't follow Linux links. If an agent's folder is one, it is reported as a folder that could not be read.
- Chat databases are read without their newest chats while the agent has them in a `-wal` file. The database is then reported as not fully read.
- `CLAUDE_CONFIG_DIR` and `CODEX_HOME` set inside WSL are not seen from Windows. Use `--path`, or run agentleak inside the distribution.

## Safety

- `scan`, `sources`, `rules` and the dashboard's report are read-only.
- Logs in UTF-8 and in UTF-16 (what `>` writes in Windows PowerShell 5.1) are read, with or without a byte order mark. `fix` keeps the encoding and doesn't add a mark. It leaves a log with invalid UTF-16 alone and says so.
- `fix` writes each file through a temporary file and an atomic rename, so an interrupted run never leaves a half-written log. Ctrl+C removes the temporary file, says how many files were finished and exits with status 1 (2 if a file had failed). Unchanged files are not touched. If an agent writes to a log while it is being redacted, `fix` leaves that log alone and says so.
- Files written in the last 2 minutes are skipped, because a running agent may still be appending. Close the agent and run again, or pass `--force`. The dashboard lists the skipped files and offers **Redact anyway**.
- Redacted values become `[REDACTED:github-token]` and similar. JSON transcripts stay valid, so agents can still open old sessions.
- Secrets are always masked in output: the first 6 and last 4 characters of values of 20 characters or more, and only the first 2 characters and the length of shorter ones.
- The dashboard listens on loopback only. Every API call needs the random token in the printed URL and a loopback `Host` header, so other websites open in your browser can't read findings or trigger a redaction.

## Limits

- Detection is pattern-based. It finds known key formats and passwords in connection URLs, not every possible secret. Generic `password=hunter2` lines are not flagged, to keep false alarms low.
- Wrapped-token detection applies only to fixed-prefix token rules. It handles one newline separator, and only for records or adjacent pairs up to 64 KiB; larger records still get ordinary detection. A `\n` sequence is treated as an escaped newline even in plain text, not only inside JSON strings.
- Chat databases are scanned line by line, so they do not get wrapped-token detection. Base64 strings inside them are read.
- Encoded secrets: only fixed-prefix token rules are applied after decoding. Nested base64 is not decoded, and a base64 string split across lines is not joined. A string that mixes the two alphabets is rejected. One secret is reported per encoded string, but the whole string is redacted. A string over 64 KiB is skipped.
- An `=` that cannot pad a run ends the candidate, so a valid encoding followed by an extra `=` is skipped; `KEY=<value>` assignments are still read. The plugin reports a decodable prefix that is already complete at the end of the log, then reports the full token when the rest arrives.
- If the first part of a wrapped key already matches a detection rule, only that part is detected and redacted; the remaining characters may stay in the log.
- Claude Code's `file-history` and Grok CLI's `rewind_points.jsonl` are scanned but not redacted: `/rewind` restores your files from them, so a redacted copy would overwrite the real file.
- Copilot Chat sessions in VS Code are scanned but not redacted: VS Code keeps open chats in memory and can write the secret back. `fix` lists them; delete those chats in VS Code and rotate the keys. Copies of the text in VS Code's own databases and in the Copilot extension's `transcripts` are not scanned.
- Grok CLI's search database (`sessions/session_search.sqlite`) is not scanned.
- Chat databases (Cursor, Codex, opencode, Kilo Code, Goose) are scanned but not redacted: changing them while the agent runs could damage your chats. `fix` lists them; delete those chats in the agent. Plain-text transcripts are redacted like any other log.
- A UTF-16 file without a byte order mark is read only if its first 8 KB are clearly text. It is taken for a binary file and skipped if fewer than a tenth of the characters there are ASCII, or if one has a code that ends in `00`, such as `─` (U+2500) or `一` (U+4E00).
- Codex's diagnostic database (`logs_*.sqlite`) is not scanned.
- Don't publish a `--json` report. The fingerprint, length and first characters are enough to guess a short password; long random keys are safe.
- Redacting from one finding rewrites the whole file, so other secrets in the same file are redacted too.

## Contributing

Adding an agent or a secret type is one YAML file and no Go code; `go test` runs each rule's own examples. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [good first issues](https://github.com/Mayanknishad9/agentleak/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

If agentleak helped you, a star on the repository helps other people find it.

## Run it on a schedule

Want `agentleak scan` to run by itself every day? See [docs/schedule.md](docs/schedule.md) for copy-paste examples for Linux (cron), macOS (launchd) and Windows (Task Scheduler). Each one saves a private report and shows how to notice when secrets are found. Only schedule the scan, not `fix`.

## License

[Apache-2.0](LICENSE)
