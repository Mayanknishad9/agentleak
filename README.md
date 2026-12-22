# agentleak

**Find the API keys your AI coding agent saved to disk, and wipe them.**

Claude Code, Codex, Copilot CLI, Gemini CLI and other agents keep a full transcript of every session on your machine, including the output of every command they ran. When an agent runs `cat .env`, `kubectl config view --raw`, `printenv` or prints a connection string while debugging, that secret is now sitting in a plain-text log in your home folder, outside every `.gitignore`, often backed up or synced.

`agentleak` scans those logs, tells you which secrets leaked and where, and redacts them in place.

```console
$ agentleak scan
Scanned 1018 files (318 MB) in 15.4s
Claude Code (983), Codex (8), Copilot CLI (27)

✗ 3 secret(s) found in agent session logs

  AWS access key ID          AKIAQW…EFGH           2× in 1 file(s)  Claude Code  last 2026-12-19
                             ~/.claude/projects/-home-me-api/3f2a…jsonl
  GitHub token               ghp_A1…b2c3           6× in 3 file(s)  Claude Code, Codex  last 2026-12-21
                             ~/.codex/sessions/2026/12/21/rollout-…jsonl
  Database URL with password pa… (16 chars)       16× in 2 file(s)  Claude Code  last 2026-09-30
                             ~/.claude/projects/-home-me-shop/9c1e…jsonl

What to do:
  1. Rotate every key above: the logs may already be synced, backed up or shared.
  2. Run "agentleak fix" to redact them from the logs.
  3. Keep secrets out of the agent's reach: load them from a secret manager,
     not a .env file in the project.

$ agentleak fix
3 secret(s) in 5 file(s) will be replaced with [REDACTED:<type>].
The rest of each file is kept; the change cannot be undone.
Redact now? [y/N] y
✓ Redacted 24 occurrence(s).
```

(Values shown are fake. The first run of this tool on its author's own machine found a real database password repeated 16 times in old Claude Code sessions.)

## Install

```sh
go install github.com/Mayanknishad9/agentleak@latest
```

Or download a binary for Windows, macOS or Linux from [Releases](https://github.com/Mayanknishad9/agentleak/releases). It's a single file with no dependencies.

## Usage

| Command | What it does |
|---|---|
| `agentleak scan` | Read-only report. Exit code 1 if anything is found, so it works in scripts and cron. |
| `agentleak scan --json` | Machine-readable report (secrets masked, plus a SHA-256 fingerprint to compare runs). |
| `agentleak fix` | Redact every finding in place, after a confirmation. `--yes` skips the prompt. |
| `agentleak serve` | Local dashboard in your browser: filter findings by severity and agent, see every file, redact per finding. |
| `agentleak sources` | List the folders it checks. |
| `agentleak rules` | List the detection rules and their severity. |
| `--path DIR` | Also scan another file or folder (repeatable), for example a project's `.aider.chat.history.md`. |

`fix` rewrites each file through a temporary file and an atomic rename, so an interrupted run never leaves a half-written log. It skips files written in the last two minutes, because a running agent may still be appending to them: close the agent and run it again, or pass `--force`. Redacted values become `[REDACTED:github-token]` and similar, which keeps JSON transcripts valid, so the agent can still open old sessions.

### Dashboard

`agentleak serve` starts a dashboard at `http://127.0.0.1:7777` and opens it. It listens on loopback only and needs the one-time token in the printed URL, so other websites open in your browser can't read it. Secrets are shown masked. Redacting from the dashboard asks first and skips files an agent is still writing.

## What it checks

Every agent and every rule is one small YAML file, compiled into the binary:

- [`adapters/`](adapters): where each agent keeps its history. Claude Code, Codex, Copilot CLI, Gemini CLI, Cline / Roo, opencode and Aider today.
- [`rules/`](rules): one file per secret type, with its severity and its own test examples.

The agents' own login files (`auth.json`, `.credentials.json`) are skipped on purpose: the agent needs them to run.

**Secrets detected:** private keys (PEM, including JSON-escaped ones split across `\n`), AWS access keys, GitHub classic and fine-grained tokens, GitLab tokens, Anthropic, OpenAI and Google API keys, Slack tokens and webhooks, Stripe live keys, Hugging Face, npm, DigitalOcean and SendGrid tokens, Telegram bot tokens, kubeconfig client keys and bearer tokens, and passwords in `postgres://`, `mysql://`, `mongodb+srv://`, `redis://` and `amqp://` URLs.

Rules are tuned for precision: obvious placeholders (`your-key-here`, `example`, `xxxx`, `<token>`) are ignored, and a token glued to other text doesn't match. On the author's 318 MB of real logs, every other string that looked like a key prefix (base64 image data containing `AKIA`, docs placeholders, the rules' own source code) was correctly left alone.

## Why this matters

- Agents run commands you don't read line by line. One `cat .env` is enough.
- Session logs live outside your repository, so `.gitignore`, pre-commit hooks and repo secret scanners never see them.
- Home folders get synced (OneDrive, iCloud, Dropbox), backed up, zipped into bug reports, and copied to new laptops.
- Security research in late 2026 found that most coding agents save tool output to disk and that several can edit their own deny rules.

## Limits

- Pattern-based: it finds known key formats and passwords in connection URLs, not every possible secret. Generic `password=hunter2` lines aren't flagged, to keep false alarms low.
- Cursor's chat history lives in a SQLite database and isn't scanned yet.
- Redacting a log doesn't un-leak the key. Rotate it.

## Contributing

Adding an agent or a secret type is one YAML file and no Go. Each rule carries its own examples, and `go test` runs them. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [good first issues](https://github.com/Mayanknishad9/agentleak/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

## License

[Apache-2.0](LICENSE)
