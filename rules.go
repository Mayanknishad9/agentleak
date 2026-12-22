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
	Severity string
	Keywords []string
	Re       *regexp.Regexp
	// Group is the submatch holding the secret itself; 0 means the whole match.
	Group int
}

// Finding is one secret occurrence on one line.
type Finding struct {
	Rule  *Rule
	Value string
	Start int // byte offsets of the secret within the line
	End   int
}

// placeholders are values people paste into docs and examples, not secrets.
var placeholder = regexp.MustCompile(`(?i)example|xxxxxxxx|your[_-]|redacted|placeholder|dummy|<[a-z_]+>|\*\*\*\*|^(?:password|passw0rd|changeme|secret|admin|root|test|pass(?:word)?123)$`)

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
