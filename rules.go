package main

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"unicode"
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
var placeholder = regexp.MustCompile(`(?i)example|xxxxxxxx|your[_-]|redacted|placeholder|dummy|<[a-z_]+>|\*\*\*\*|^\{\w+\}$|(?-i:^\$\{?[A-Z_][A-Z0-9_]*\}?$)|^(?:postgres|mypassword|password|passw0rd|changeme|secret|admin|root|test|pass(?:word)?123)$`)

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
	sort.SliceStable(fs, func(i, j int) bool { return less(fs[i], fs[j]) })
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
	r := []rune(v)
	for i, c := range r {
		if !unicode.IsPrint(c) { // a log can hold terminal escapes
			r[i] = '?'
		}
	}
	if len(r) < 20 {
		return fmt.Sprintf("%s… (%d chars)", string(r[:min(2, len(r))]), len(r))
	}
	return string(r[:6]) + "…" + string(r[len(r)-4:])
}
