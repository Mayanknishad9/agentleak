package main

import (
	"encoding/base64"
	"encoding/json"
)

// maxBase64Size bounds one encoded candidate, padding included. A longer run
// is skipped as a whole: it is never cut into fragments that could match.
const maxBase64Size = 64 << 10

// minBase64Size is the shortest encoded string the detector decodes. The
// shortest secret a token rule can match is slack-token's xoxb- plus ten
// characters, 15 bytes, which needs 20 base64 bytes.
const minBase64Size = 20

// minDecodedSize is the shortest decoded value any token rule can match.
const minDecodedSize = 15

// Strict decoders reject non-zero trailing bits, so a value is never repaired.
var (
	base64Std    = base64.StdEncoding.Strict()
	base64RawStd = base64.RawStdEncoding.Strict()
	base64URL    = base64.URLEncoding.Strict()
	base64RawURL = base64.RawURLEncoding.Strict()
)

// findBase64 returns one finding for each base64-encoded string in data whose
// decoded text holds a secret that a token rule matches. The whole encoded
// string, padding included, is the finding span, so a later redaction removes
// it in one piece. Value is the decoded secret, as in FindLine.
//
// Only token rules are checked: their fixed key prefix is what makes a hit in
// decoded data trustworthy. The decoded text is scanned once, left to right,
// and is not decoded again.
//
// Decoded bytes are read as they are. A NUL byte or invalid UTF-8 does not
// stop a match: a secret can sit inside any container, and the token rules
// are byte based.
func findBase64(data []byte) []Finding {
	var out []Finding
	var buf []byte // one decode buffer per call, reused for each candidate
	jsonChecked, jsonText := false, false
	for i := 0; i < len(data); {
		if !isBase64Byte(data[i]) {
			i++
			continue
		}
		// In a valid JSON record, a backslash directly before a candidate is
		// escape syntax, not data. The escaped letter (for example n, t or r)
		// is a base64 character, so skip the whole escape and let the next
		// byte start the candidate. An even run of backslashes is a literal
		// backslash, and non-JSON text is left alone: a backslash there is a
		// plain separator. A literal base64 character directly before a
		// candidate in text (id=<value>) is still read as one run.
		if i > 0 && data[i-1] == '\\' {
			if !jsonChecked {
				jsonChecked, jsonText = true, json.Valid(data)
			}
			if jsonText {
				n := 0
				for j := i - 1; j >= 0 && data[j] == '\\'; j-- {
					n++
				}
				if n%2 == 1 {
					i++ // skip the escaped character
					if data[i-1] == 'u' && i+4 <= len(data) {
						i += 4 // \uXXXX: the escape holds four hex digits
					}
					continue
				}
			}
		}
		start := i
		std, url := false, false
		for i < len(data) && isBase64Byte(data[i]) {
			switch data[i] {
			case '+', '/':
				std = true
			case '-', '_':
				url = true
			}
			i++
		}
		coreEnd := i
		pad := 0
		for pad < 2 && i < len(data) && data[i] == '=' {
			pad++
			i++
		}
		// An '=' that cannot pad this run ends it, as in KEY=<value>. The
		// next run is scanned on its own, so a common assignment is not lost.
		if pad > 0 && !base64LengthOK(coreEnd-start, pad) {
			continue
		}
		// A third '=' means malformed padding. Skip the run as a whole.
		if i < len(data) && data[i] == '=' {
			for i < len(data) && data[i] == '=' {
				i++
			}
			continue
		}
		end := coreEnd + pad
		coreLen := coreEnd - start
		switch {
		case std && url: // mixed alphabets are not base64
			continue
		case coreLen < minBase64Size:
			continue
		case end-start > maxBase64Size: // too large to read: skip it whole
			continue
		}
		dec := base64Decoder(url, pad)
		if need := base64.StdEncoding.DecodedLen(end-start) + 3; cap(buf) < need {
			buf = make([]byte, need)
		} else {
			buf = buf[:need]
		}
		n, err := dec.Decode(buf, data[start:end])
		if err != nil {
			continue
		}
		if r, v, ok := encodedSecret(buf[:n]); ok {
			out = append(out, Finding{Rule: r, Value: v, Start: start, End: end})
		}
	}
	return out
}

// base64LengthOK reports whether the padding count fits the core length.
func base64LengthOK(coreLen, pad int) bool {
	switch pad {
	case 0:
		return coreLen%4 != 1
	case 1:
		return coreLen%4 == 3
	case 2:
		return coreLen%4 == 2
	}
	return false
}

// base64Decoder returns the strict decoder for one alphabet and padding form.
// A run with no '+' or '/' is valid in both alphabets and decodes the same
// bytes, so the standard decoder serves it.
func base64Decoder(url bool, pad int) *base64.Encoding {
	switch {
	case url && pad > 0:
		return base64URL
	case url:
		return base64RawURL
	case pad > 0:
		return base64Std
	}
	return base64RawStd
}

// encodedSecret returns the token-rule match that starts earliest in decoded,
// with rule order as the tie-breaker, or false. It reuses the plain matcher,
// the shared keyword prefilter and the placeholder filter, and never calls
// FindLine. The keyword set is built once per candidate, and the matcher reads
// a window around each keyword, so random bytes that happen to hold a short
// keyword cannot make a rule scan the whole buffer.
func encodedSecret(decoded []byte) (*Rule, string, bool) {
	if len(decoded) < minDecodedSize {
		return nil, "", false
	}
	present := keywordsIn(decoded)
	var best *Rule
	bestStart := 0
	bestValue := ""
	for i := range rules {
		r := &rules[i]
		if !r.Token || !present.any(r.Keywords) {
			continue
		}
		for _, m := range r.find(decoded) {
			s, e := m[2*r.Group], m[2*r.Group+1]
			if s < 0 {
				continue
			}
			if best != nil && s >= bestStart {
				continue // a later rule never overtakes an equal or earlier start
			}
			if placeholder.Match(decoded[s:e]) {
				continue
			}
			best, bestStart, bestValue = r, s, string(decoded[s:e])
		}
	}
	return best, bestValue, best != nil
}

func isBase64Byte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
		return true
	}
	return c == '+' || c == '/' || c == '-' || c == '_'
}
