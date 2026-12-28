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
	// Token rules match a key with a fixed prefix, so only the text around a
	// keyword needs the regex.
	Token bool
	// DotWithin skips a keyword with no '.' in the next DotWithin bytes; 0 is off.
	DotWithin int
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
		for _, m := range r.find(line) {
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
	out = dropOverlaps(out)
	if showMaybe {
		out = append(out, findMaybe(line, out)...)
	}
	return out
}

// find returns every match of the rule. One log line can hold megabytes of
// base64 where a keyword such as AKIA appears by chance, so a token rule reads
// a window around each keyword instead of the whole line.
func (r *Rule) find(line []byte) [][]int {
	if !r.Token {
		return r.Re.FindAllSubmatchIndex(line, -1)
	}
	var at [][2]int // window start and end
	for _, k := range r.Keywords {
		for i := 0; ; {
			j := bytes.Index(line[i:], []byte(k))
			if j < 0 {
				break
			}
			i += j + len(k)
			if r.DotWithin > 0 && bytes.IndexByte(line[i:min(i+r.DotWithin, len(line))], '.') < 0 {
				continue
			}
			end := min(i+512, len(line))
			for end < len(line) && isTokenByte(line[end]) {
				end++
			}
			at = append(at, [2]int{max(0, i-len(k)-64), end})
		}
	}
	sort.Slice(at, func(i, j int) bool { return at[i][0] < at[j][0] })
	var out [][]int
	for i := 0; i < len(at); {
		s, e := at[i][0], at[i][1]
		for i++; i < len(at) && at[i][0] <= e; i++ {
			e = max(e, at[i][1])
		}
		for _, m := range r.Re.FindAllSubmatchIndex(line[s:e], -1) {
			for g := range m {
				if m[g] >= 0 {
					m[g] += s
				}
			}
			out = append(out, m)
		}
	}
	return out
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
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
