package main

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"sync"
	"unicode"
)

// Rule detects one kind of secret. Keywords are cheap literal prefilters:
// the regex only runs on a line that contains one of them.
type Rule struct {
	ID        string
	Name      string
	Severity  string
	RotateURL string // optional provider-owned rotation or revocation guide
	Keywords  []string
	Re        *regexp.Regexp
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

// FindLine returns the secrets on one line, in order, without overlaps. A
// secret is found as plain text or inside a base64-encoded string.
func FindLine(line []byte) []Finding {
	plain := findPlain(line)
	enc := findBase64(line)
	if len(enc) == 0 {
		return plain
	}
	return combine(plain, enc)
}

// findPlain returns the secrets that appear in line as plain text. Wrapped
// windows and base64 decoding both use it, so neither decodes encoded data.
func findPlain(line []byte) []Finding {
	var out []Finding
	present := keywordsIn(line)
	for i := range rules {
		r := &rules[i]
		if !present.any(r.Keywords) {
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
	return dropOverlaps(out)
}

// tagged marks a finding that covers a whole base64 candidate.
type tagged struct {
	Finding
	encoded bool
}

// combine merges plain findings with base64 findings into one sorted, non-
// overlapping list. Plain findings that overlap each other keep the earliest
// one, as dropOverlaps does. A base64 candidate that overlaps a plain match
// becomes one span over both, so redaction never cuts a candidate in half and
// never leaves part of an ordinary secret behind. The plain rule names that
// merged redaction.
func combine(plain, enc []Finding) []Finding {
	fs := make([]tagged, 0, len(plain)+len(enc))
	for _, f := range plain {
		fs = append(fs, tagged{f, false})
	}
	for _, f := range enc {
		fs = append(fs, tagged{f, true})
	}
	sort.SliceStable(fs, func(i, j int) bool { return less(fs[i].Finding, fs[j].Finding) })
	out := make([]Finding, 0, len(fs))
	cur := fs[0]
	curHasEnc := cur.encoded // true when cur covers a base64 candidate
	for _, f := range fs[1:] {
		if f.Start >= cur.End {
			out = append(out, cur.Finding)
			cur = f
			curHasEnc = f.encoded
			continue
		}
		if !cur.encoded && !f.encoded {
			// Two plain findings need no second span. But once a candidate
			// was merged in, dropping this finding can leave its tail
			// outside the span, so extend to cover it.
			if curHasEnc && f.End > cur.End {
				cur.End = f.End
			}
			continue
		}
		if cur.encoded && !f.encoded {
			cur.Rule, cur.Value = f.Rule, f.Value
		}
		if f.End > cur.End {
			cur.End = f.End
		}
		cur.encoded = cur.encoded && f.encoded
		curHasEnc = curHasEnc || f.encoded
	}
	return append(out, cur.Finding)
}

// maxWrappedSize bounds the buffer FindWrapped may join. A wrapped token is
// split across two adjacent records, which are usually far smaller.
const maxWrappedSize = 64 << 10

// FindWrapped returns token-rule findings that one newline separator broke.
// A separator is LF, CRLF, or a JSON escape (\n, or \r\n) whose backslash is
// not itself escaped. Each finding crosses exactly one removed separator:
// Value is the joined token, and Start and End are byte offsets in data that
// include the separator. Ordinary findings, and base64 candidates, are left
// to FindLine; a candidate that overlaps one is dropped, so a complete token
// is never extended.
func FindWrapped(data []byte) []Finding {
	if len(data) == 0 || len(data) > maxWrappedSize {
		return nil
	}
	seps := newlineSeparators(data)
	if len(seps) == 0 {
		return nil
	}
	return findWrapped(data, seps, findPlain(data))
}

// findWrapped is FindWrapped with the separator list and ordinary findings
// already known, so callers that need both do not scan the data twice.
func findWrapped(data []byte, seps [][2]int, ordinary []Finding) []Finding {
	var out []Finding
	tried := map[wrapWindow]int{}
	present := keywordsIn(data)
	// An intact keyword can only be wrapped at the end of the token-byte run
	// around it. A keyword that the separator split is handled separately.
	for i := range rules {
		r := &rules[i]
		if !r.Token {
			continue
		}
		for _, kw := range r.Keywords {
			if !present.any([]string{kw}) {
				continue
			}
			kwb := []byte(kw)
			allToken := true
			for _, c := range kwb {
				if !isTokenByte(c) {
					allToken = false
					break
				}
			}
			// A run of token bytes can hold many copies of a keyword. Find
			// its bounds once and reuse them for the other occurrences.
			runStart, runEnd := -1, -1
			for at := 0; at < len(data); {
				j := bytes.Index(data[at:], kwb)
				if j < 0 {
					break
				}
				p := at + j
				at = p + len(kw)
				if allToken && p >= runStart && p+len(kw) <= runEnd {
					out = append(out, r.tryIntactKeyword(data, seps, p, len(kw), runStart, runEnd, ordinary, tried)...)
					continue
				}
				rs, re := tokenRun(data, p, len(kw))
				if allToken {
					runStart, runEnd = rs, re
				}
				out = append(out, r.tryIntactKeyword(data, seps, p, len(kw), rs, re, ordinary, tried)...)
			}
		}
	}
	out = append(out, wrappedBySplitKeyword(data, seps, ordinary)...)
	return dropOverlaps(out)
}

// wrapWindow identifies candidate work for one rule and separator. left is
// the smallest window start tried so far; a later window that starts before
// it must run again, one that starts at or after it is already covered.
type wrapWindow struct {
	rule  *Rule
	sep   [2]int
	right int
}

func firstWindow(tried map[wrapWindow]int, r *Rule, sep [2]int, left, right int) bool {
	k := wrapWindow{rule: r, sep: sep, right: right}
	if old, ok := tried[k]; ok && left >= old {
		return false
	}
	tried[k] = left
	return true
}

// tokenRun returns the token-byte run that contains data[p:p+kwLen].
func tokenRun(data []byte, p, kwLen int) (int, int) {
	start := p
	for start > 0 && isTokenByte(data[start-1]) {
		start--
	}
	end := p + kwLen
	for end < len(data) && isTokenByte(data[end]) {
		end++
	}
	return start, end
}

// tryIntactKeyword tries the one separator after the keyword's token-byte run
// and the one before the token-byte run that leads into the keyword. The
// surrounding window mirrors the window Rule.find uses around a keyword.
func (r *Rule) tryIntactKeyword(data []byte, seps [][2]int, p, kwLen, back, fwd int, ordinary []Finding, tried map[wrapWindow]int) []Finding {
	var out []Finding
	left := max(0, p-64)
	if i := sepAtStart(seps, fwd); i >= 0 {
		sep := seps[i]
		right := sep[1]
		for right < len(data) && isTokenByte(data[right]) {
			right++
		}
		if firstWindow(tried, r, sep, left, right) {
			out = append(out, r.tryWrapped(data, sep, left, right, ordinary)...)
		}
	}
	if back < p { // token bytes before the keyword, as in a mid-token keyword
		if i := sepAtEnd(seps, back); i >= 0 {
			sep := seps[i]
			if sep[0] >= left && firstWindow(tried, r, sep, left, fwd) {
				out = append(out, r.tryWrapped(data, sep, left, fwd, ordinary)...)
			}
		}
	}
	return out
}

// wrappedBySplitKeyword joins around a separator that splits a rule keyword,
// such as gh<sep>p_. A keyword split pair is checked first, so separators
// with ordinary text next to them cost almost nothing.
func wrappedBySplitKeyword(data []byte, seps [][2]int, ordinary []Finding) []Finding {
	splits := keywordSplits()
	var out []Finding
	for _, sep := range seps {
		if sep[0] == 0 || sep[1] >= len(data) {
			continue
		}
		for _, k := range splits[[2]byte{data[sep[0]-1], data[sep[1]]}] {
			if !bytes.HasSuffix(data[:sep[0]], []byte(k.kw[:k.at])) || !bytes.HasPrefix(data[sep[1]:], []byte(k.kw[k.at:])) {
				continue
			}
			left := max(0, sep[0]-k.at-64)
			right := sep[1]
			for right < len(data) && isTokenByte(data[right]) {
				right++
			}
			out = append(out, k.rule.tryWrapped(data, sep, left, right, ordinary)...)
		}
	}
	return out
}

// tryWrapped removes sep from the local window [left:right] and returns the
// matches of r that cross the removed span. Start and End map back to data.
func (r *Rule) tryWrapped(data []byte, sep [2]int, left, right int, ordinary []Finding) []Finding {
	left, right = max(0, left), min(right, len(data))
	if sep[0] < left || sep[1] > right {
		return nil
	}
	joined := make([]byte, 0, right-left-(sep[1]-sep[0]))
	joined = append(joined, data[left:sep[0]]...)
	joined = append(joined, data[sep[1]:right]...)
	at := sep[0] - left // where the separator was in joined
	var out []Finding
	for _, m := range r.find(joined) {
		s, e := m[2*r.Group], m[2*r.Group+1]
		if s < 0 || s >= at || e <= at {
			continue // the match does not cross the removed separator
		}
		if s == 0 && left > 0 {
			continue // a cut window edge is not a real token boundary
		}
		v := string(joined[s:e])
		if placeholder.MatchString(v) {
			continue
		}
		f := Finding{Rule: r, Value: v, Start: left + s, End: left + e + sep[1] - sep[0]}
		if !overlapsAny(f, ordinary) {
			out = append(out, f)
		}
	}
	return out
}

// sepAtStart returns the index of the separator that starts at pos, or -1.
func sepAtStart(seps [][2]int, pos int) int {
	i := sort.Search(len(seps), func(i int) bool { return seps[i][0] >= pos })
	if i < len(seps) && seps[i][0] == pos {
		return i
	}
	return -1
}

// sepAtEnd returns the index of the separator that ends at pos, or -1.
func sepAtEnd(seps [][2]int, pos int) int {
	i := sort.Search(len(seps), func(i int) bool { return seps[i][1] >= pos })
	if i < len(seps) && seps[i][1] == pos {
		return i
	}
	return -1
}

// keywordSplit is one way a separator can split a token rule keyword.
type keywordSplit struct {
	rule *Rule
	kw   string
	at   int
}

var (
	keywordSplitOnce sync.Once
	keywordSplitsMap map[[2]byte][]keywordSplit
)

// keywordSplits pairs the bytes on each side of a split keyword with its rule.
func keywordSplits() map[[2]byte][]keywordSplit {
	keywordSplitOnce.Do(func() {
		keywordSplitsMap = map[[2]byte][]keywordSplit{}
		for i := range rules {
			r := &rules[i]
			if !r.Token {
				continue
			}
			for _, kw := range r.Keywords {
				for at := 1; at < len(kw); at++ {
					pair := [2]byte{kw[at-1], kw[at]}
					keywordSplitsMap[pair] = append(keywordSplitsMap[pair], keywordSplit{rule: r, kw: kw, at: at})
				}
			}
		}
	})
	return keywordSplitsMap
}

// newlineSeparators returns the [start:end] spans of newline separators in
// data: LF, CRLF, and JSON-escaped \n or \r\n. An even run of backslashes is
// a literal escaped backslash, so \\n is not a newline separator.
func newlineSeparators(data []byte) [][2]int {
	var out [][2]int
	for i := 0; i < len(data); {
		switch data[i] {
		case '\n':
			out = append(out, [2]int{i, i + 1})
			i++
		case '\r':
			if i+1 < len(data) && data[i+1] == '\n' {
				out = append(out, [2]int{i, i + 2})
				i += 2
			} else {
				i++
			}
		case '\\':
			j := i
			for j < len(data) && data[j] == '\\' {
				j++
			}
			next := j + 1
			if (j-i)%2 == 1 && j < len(data) {
				switch {
				case data[j] == 'n':
					out = append(out, [2]int{j - 1, j + 1})
				case data[j] == 'r' && j+2 < len(data) && data[j+1] == '\\' && data[j+2] == 'n':
					out = append(out, [2]int{j - 1, j + 3})
					next = j + 3
				}
			}
			i = next
		default:
			i++
		}
	}
	return out
}

// overlapsAny reports whether f shares a byte with any finding in fs.
func overlapsAny(f Finding, fs []Finding) bool {
	for _, g := range fs {
		if f.Start < g.End && g.Start < f.End {
			return true
		}
	}
	return false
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

// keywordSet holds the rule keywords that occur in a piece of text.
type keywordSet []string

func (s keywordSet) any(kws []string) bool {
	for _, k := range kws {
		if slices.Contains(s, k) {
			return true
		}
	}
	return false
}

// keywordTable finds every keyword in one pass over the text. first marks the
// two bytes that a keyword can start with; byPair lists those keywords.
type keywordTable struct {
	first  [1 << 16]bool
	byPair map[uint16][]string
}

var keywordIndex = sync.OnceValue(func() *keywordTable {
	ix := &keywordTable{byPair: map[uint16][]string{}}
	for _, r := range rules {
		for _, k := range r.Keywords {
			pair := uint16(k[0])<<8 | uint16(k[1])
			ix.first[pair] = true
			if !slices.Contains(ix.byPair[pair], k) {
				ix.byPair[pair] = append(ix.byPair[pair], k)
			}
		}
	}
	return ix
})

func keywordsIn(text []byte) (found keywordSet) {
	ix := keywordIndex()
	if len(text) == 0 {
		return nil
	}
	pair := uint16(text[0])
	for i, c := range text[1:] {
		pair = pair<<8 | uint16(c)
		if !ix.first[pair] {
			continue
		}
		for _, k := range ix.byPair[pair] {
			if !slices.Contains(found, k) && bytes.HasPrefix(text[i:], []byte(k)) {
				found = append(found, k)
			}
		}
	}
	return found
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
