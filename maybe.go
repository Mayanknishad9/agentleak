package main

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

// showMaybe adds unconfirmed matches to every finding list. Only "scan --maybe"
// sets it, before the scan starts: fix and the hook must never act on a guess.
var showMaybe bool

var maybeRule = Rule{ID: "maybe", Name: "Possible secret", Severity: "maybe"}

// maybeWords end the names people give to secrets. They are fixed strings, as
// in Rule.Keywords, because a regex over every line is far slower.
var maybeWords = []string{
	"token", "Token", "TOKEN", "secret", "Secret", "SECRET", "key", "Key", "KEY",
	"password", "Password", "PASSWORD", "passwd", "PASSWD", "pwd", "PWD", "Bearer ", "bearer ",
}

const maybeValue = `([A-Za-z0-9_+/=.~!@#%^*-]{16,200})`

var (
	afterName   = regexp.MustCompile(`^(?:\\*["'])?\s*[=:]\s*(?:\\*["'])?` + maybeValue) // =x, : "x", \": \"x
	afterBearer = regexp.MustCompile(`^` + maybeValue)
	secretKey   = regexp.MustCompile(`(?i)(?:api|access|private|secret|signing|encryption|auth)[_-]?key$`)
	codePath    = regexp.MustCompile(`^[A-Za-z_]\w{0,23}(?:\.[A-Za-z_]\w{0,23})+$`) // process.env.API_KEY
)

// findMaybe returns values on the line that look like a secret but match no
// rule. known are the findings the rules made there.
func findMaybe(line []byte, known []Finding) []Finding {
	var out []Finding
	for _, w := range maybeWords {
		re := afterName
		if strings.HasSuffix(w, " ") {
			re = afterBearer
		}
		for i := 0; ; {
			j := bytes.Index(line[i:], []byte(w))
			if j < 0 {
				break
			}
			i += j + len(w)
			m := re.FindSubmatchIndex(line[i:min(i+256, len(line))])
			if m == nil || strings.EqualFold(w, "key") && !secretKey.Match(line[max(0, i-16):i]) {
				continue
			}
			s, e := i+m[2], i+m[3]
			v := string(line[s:e])
			if looksRandom(v) && !codePath.MatchString(v) && !placeholder.MatchString(v) && !overlaps(known, s, e) {
				out = append(out, Finding{Rule: &maybeRule, Value: v, Start: s, End: e})
			}
		}
	}
	return dropOverlaps(out)
}

func overlaps(fs []Finding, start, end int) bool {
	for _, f := range fs {
		if start < f.End && f.Start < end {
			return true
		}
	}
	return false
}

// looksRandom tells a key from code and prose: it needs letters, digits and
// at least 3 bits of entropy a character. Random hex has about 3.5.
func looksRandom(v string) bool {
	if !strings.ContainsAny(v, "0123456789") || !strings.ContainsAny(strings.ToLower(v), "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	var count [256]float64
	for i := 0; i < len(v); i++ {
		count[v[i]]++
	}
	bits := 0.0
	for _, c := range count {
		if c > 0 {
			p := c / float64(len(v))
			bits -= p * math.Log2(p)
		}
	}
	return bits >= 3
}

// splitMaybe separates confirmed leaks from guesses, and drops a guess that a
// rule confirmed elsewhere.
func splitMaybe(all []*Leak) (leaks, maybe []*Leak) {
	confirmed := map[string]bool{}
	for _, l := range all {
		if l.RuleID != maybeRule.ID {
			leaks = append(leaks, l)
			confirmed[l.Fingerprint] = true
		}
	}
	for _, l := range all {
		if l.RuleID == maybeRule.ID && !confirmed[l.Fingerprint] {
			maybe = append(maybe, l)
		}
	}
	return leaks, maybe
}
