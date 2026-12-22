# Contributing to agentleak

Most contributions are one YAML file: a new **rule** (a secret type) or a new **adapter** (an agent's history folder). No Go needed.

## Add a rule

1. Copy an existing file in [`rules/`](rules), for example `rules/npm-token.yaml`, to `rules/<your-id>.yaml`.
2. Fill in the fields:

   | Field | Meaning |
   |---|---|
   | `id` | lower-case-hyphenated, same as the file name |
   | `name` | shown in the report |
   | `severity` | `critical`, `high`, `medium` or `low` |
   | `keywords` | fixed strings that must appear on the line; they keep scans fast. Use the key's prefix |
   | `token` | `true` for a key with a fixed prefix: it must start at a word boundary or after a JSON escape like `\n` |
   | `pattern` | Go [RE2](https://github.com/google/re2/wiki/Syntax) regex |
   | `secret_group` | capture group holding the secret, if the pattern also matches context (like `password` in a URL) |
   | `examples.match` | lines that must match, and the exact secret found |
   | `examples.ignore` | lines that must not match: placeholders, look-alikes |

3. Run `go test ./...`. Your examples run as tests.

**Never put a real-looking key in an example.** Split the prefix with `${}` and build long runs with `${rep:TEXT:N}`. For example, `gh${}p_${rep:A1b2:9}` becomes `ghp_A1b2A1b2…` only at test time. A test fails if an example would match without that. This keeps GitHub push protection and other scanners quiet.

Prefer precision to recall. A rule that cries wolf gets ignored. Add `ignore` examples for docs placeholders you've seen.

## Add an adapter

Copy a file in [`adapters/`](adapters):

```yaml
id: my-agent
name: My Agent
homepage: https://example.com/my-agent
paths:
  - ~/.my-agent/sessions        # ~/ = home folder; $APPDATA/... also works
skip:
  - token.json                  # the agent's own login file: never scanned or redacted
```

List only folders that hold session history, logs or caches the agent writes. Check them on a real install, and say in the PR which OS and agent version you checked.

## Code changes

- `go vet ./...` and `go test ./...` must pass. CI runs them on every PR.
- Keep changes small and focused. Open an issue first for anything bigger than a bug fix.
- Never commit real secrets, even revoked ones.

## Sign-off

Add a DCO sign-off to each commit (`git commit -s`). By signing off you confirm you wrote the change and can contribute it under the [Apache-2.0](LICENSE) license.
