package main

import (
	"bytes"
	"fmt"
	"regexp"
)

// Rule detects one kind of secret. Keywords are cheap literal prefilters:
// the regex only runs on a line that contains one of them.
type Rule struct {
	ID       string
	Name     string
	Keywords []string
	Re       *regexp.Regexp
	// Group is the submatch holding the secret itself; 0 means the whole match.
	Group int
}

// Session logs store tool output inside JSON strings, so a newline in a
// private key appears as the two characters `\n`. `(?:\\n|\n)` matches both.
const nl = `(?:\\r\\n|\\n|\r?\n)`

// tok matches a token that starts at a word boundary. In session logs a
// token often follows an escaped newline ("\nghp_..."), where \b sees no
// boundary between "n" and "g", so an escape sequence also counts.
func tok(pattern string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_]|\\[nrt])(` + pattern + `)`)
}

var rules = []Rule{
	{ID: "private-key", Name: "Private key", Keywords: []string{"PRIVATE KEY-----"},
		Re: regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:` + nl + `|[A-Za-z0-9+/=: \t-])+?-----END (?:[A-Z]+ )?PRIVATE KEY-----`)},
	{ID: "aws-access-key", Name: "AWS access key ID", Keywords: []string{"AKIA", "ASIA"},
		Re: tok(`(?:AKIA|ASIA)[A-Z2-7]{16}\b`), Group: 1},
	{ID: "github-token", Name: "GitHub token", Keywords: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		Re: tok(`gh[pousr]_[A-Za-z0-9]{36,255}\b`), Group: 1},
	{ID: "github-pat", Name: "GitHub fine-grained token", Keywords: []string{"github_pat_"},
		Re: tok(`github_pat_[A-Za-z0-9_]{60,255}\b`), Group: 1},
	{ID: "gitlab-token", Name: "GitLab token", Keywords: []string{"glpat-"},
		Re: tok(`glpat-[A-Za-z0-9_-]{20,}\b`), Group: 1},
	{ID: "anthropic-key", Name: "Anthropic API key", Keywords: []string{"sk-ant-"},
		Re: tok(`sk-ant-[A-Za-z0-9_-]{32,}`), Group: 1},
	{ID: "openai-key", Name: "OpenAI API key", Keywords: []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"},
		Re: tok(`sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`), Group: 1},
	{ID: "google-api-key", Name: "Google API key", Keywords: []string{"AIza"},
		Re: tok(`AIza[0-9A-Za-z_-]{35}\b`), Group: 1},
	{ID: "slack-token", Name: "Slack token", Keywords: []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"},
		Re: tok(`xox[abprs]-[A-Za-z0-9-]{10,}\b`), Group: 1},
	{ID: "slack-webhook", Name: "Slack webhook URL", Keywords: []string{"hooks.slack.com/services/"},
		Re: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}`)},
	{ID: "stripe-key", Name: "Stripe live key", Keywords: []string{"sk_live_", "rk_live_"},
		Re: tok(`[sr]k_live_[A-Za-z0-9]{20,}\b`), Group: 1},
	{ID: "huggingface-token", Name: "Hugging Face token", Keywords: []string{"hf_"},
		Re: tok(`hf_[A-Za-z]{34,}\b`), Group: 1},
	{ID: "npm-token", Name: "npm token", Keywords: []string{"npm_"},
		Re: tok(`npm_[A-Za-z0-9]{36}\b`), Group: 1},
	{ID: "digitalocean-token", Name: "DigitalOcean token", Keywords: []string{"dop_v1_", "doo_v1_"},
		Re: tok(`do[op]_v1_[a-f0-9]{64}\b`), Group: 1},
	{ID: "sendgrid-key", Name: "SendGrid API key", Keywords: []string{"SG."},
		Re: tok(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`), Group: 1},
	{ID: "telegram-bot-token", Name: "Telegram bot token", Keywords: []string{":AA"},
		Re: tok(`[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b`), Group: 1},
	{ID: "kubeconfig-credential", Name: "Kubernetes credential", Keywords: []string{"client-key-data", "token:"},
		// A kubeconfig client key, or a bearer token in a kubeconfig user entry.
		Re:    regexp.MustCompile(`(?:client-key-data|\btoken):\s*(?:\\?")?([A-Za-z0-9+/=._-]{40,})`),
		Group: 1},
	{ID: "db-url-password", Name: "Database URL with password", Keywords: []string{"://"},
		Re:    regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:/\s"'\\@]+:([^@\s"'\\/]{6,})@`),
		Group: 1},
}

// Finding is one secret occurrence on one line.
type Finding struct {
	Rule  *Rule
	Value string
	Start int // byte offsets of the secret within the line
	End   int
}

// placeholders are values people paste into docs and examples, not secrets.
var placeholder = regexp.MustCompile(`(?i)example|xxxxxxxx|your[_-]|redacted|placeholder|dummy|<[a-z_]+>|\*\*\*\*`)

// FindLine returns the secrets on one line, in order, without overlaps.
func FindLine(line []byte) []Finding {
	var out []Finding
	for i := range rules {
		r := &rules[i]
		if !hasAny(line, r.Keywords) {
			continue
		}
		for _, m := range r.Re.FindAllSubmatchIndex(line, -1) {
			s, e := m[2*r.Group], m[2*r.Group+1]
			if s < 0 {
				continue
			}
			v := string(line[s:e])
			if placeholder.MatchString(v) {
				continue
			}
			out = append(out, Finding{Rule: r, Value: v, Start: s, End: e})
		}
	}
	return dropOverlaps(out)
}

func hasAny(line []byte, kws []string) bool {
	for _, k := range kws {
		if bytes.Contains(line, []byte(k)) {
			return true
		}
	}
	return false
}

// dropOverlaps keeps the earliest, then longest, finding where two overlap,
// so a key inside a private-key block is reported once.
func dropOverlaps(fs []Finding) []Finding {
	if len(fs) < 2 {
		return fs
	}
	sortFindings(fs)
	out := fs[:1]
	for _, f := range fs[1:] {
		if f.Start < out[len(out)-1].End {
			continue
		}
		out = append(out, f)
	}
	return out
}

func sortFindings(fs []Finding) {
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0 && less(fs[j], fs[j-1]); j-- {
			fs[j], fs[j-1] = fs[j-1], fs[j]
		}
	}
}

func less(a, b Finding) bool {
	if a.Start != b.Start {
		return a.Start < b.Start
	}
	return a.End-a.Start > b.End-b.Start
}

// Redact replaces every finding on the line with [REDACTED:<rule>]. The
// placeholder has no quotes or backslashes, so a JSON line stays valid.
func Redact(line []byte, fs []Finding) []byte {
	if len(fs) == 0 {
		return line
	}
	var b bytes.Buffer
	prev := 0
	for _, f := range fs {
		b.Write(line[prev:f.Start])
		b.WriteString("[REDACTED:" + f.Rule.ID + "]")
		prev = f.End
	}
	b.Write(line[prev:])
	return b.Bytes()
}

// Mask shows enough of a secret to recognise it, never enough to use it.
func Mask(v string) string {
	if len(v) < 20 {
		return fmt.Sprintf("%s… (%d chars)", v[:2], len(v))
	}
	return v[:6] + "…" + v[len(v)-4:]
}
