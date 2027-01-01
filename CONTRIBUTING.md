# Contributing to agentleak

Most contributions are one YAML file: a new **rule** (a secret type) or a new **adapter** (an agent's history folder). No Go needed.

## Claim an issue

Comment on an open [issue](https://github.com/Mayanknishad9/agentleak/issues) to claim it, and wait to be assigned before you start. Take one issue at a time: once your pull request is open, you can claim the next. If you can't finish, say so and someone else can take it.

## Open a pull request

1. Install Go 1.25 or newer. Fork the repo, clone your fork and create a branch.
2. Make the change and run `go test ./...`.
3. Commit with `git commit -s`, push to your fork and open a pull request against `master`.
4. Put `Closes #N` in the description, with the number of your issue.

Keep to one issue per pull request.

**Winter of Code Social:** say in the pull request that you are taking part, so it gets the `wocs` and level labels before it is merged. Points depend on those labels.

## AI use

AI help is allowed. You must understand and test your change and be able to explain it in review. Say in the pull request that you used AI. Pull requests that nobody has tested or can explain will be closed.

## Add a rule

1. Copy an existing file in [`rules/`](rules), for example `rules/npm-token.yaml`, to `rules/<your-id>.yaml`.
2. Fill in the fields:

   | Field | Meaning |
   |---|---|
   | `id` | lower-case-hyphenated, same as the file name |
   | `name` | shown in the report |
   | `severity` | `critical`, `high`, `medium` or `low` |
   | `rotate_url` | optional official HTTPS provider page or guide for revoking or rotating this credential; omit for generic secrets, never use a URL built from scanned content, and cite the source in the PR |
   | `keywords` | fixed strings that must appear on the line; they keep scans fast. Use the key's prefix |
   | `token` | `true` for a key with a fixed prefix: it must start at a word boundary or after a JSON escape like `\n` |
   | `dot_within` | optional, with `token`: skip a keyword with no `.` in the next N characters. For short keywords that turn up in base64 |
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
- The browser version is in [`site/`](site) and uses the same Go scanner. Build and test it with:

  ```sh
  GOOS=js GOARCH=wasm go build -trimpath -ldflags "-s -w" -o site/agentleak.wasm .
  cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" site/
  node site/test.mjs
  ```

- Keep changes small and focused. Open an issue first for anything bigger than a bug fix.
- Never commit real secrets, even revoked ones.

## Sign-off

Add a DCO sign-off to each commit (`git commit -s`). By signing off you confirm you wrote the change and can contribute it under the [Apache-2.0](LICENSE) license.
