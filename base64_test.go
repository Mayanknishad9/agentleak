package main

import (
	"encoding/base64"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
)

func b64Std(s string) string    { return base64.StdEncoding.EncodeToString([]byte(s)) }
func b64StdRaw(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) }
func b64URL(s string) string    { return base64.URLEncoding.EncodeToString([]byte(s)) }
func b64URLRaw(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// alphaMarker encodes to runs of '+' (standard) or '-' (URL-safe), so test
// fixtures really use the two alphabets.
const alphaMarker = "\xfb\xef\xbe"

// minToken is the shortest secret a token rule can match: xoxb- plus ten
// characters in slack-token.yaml. Raw base64 needs 20 bytes for 15 bytes.
const minToken = "xoxb-1234567890"

func TestFindBase64(t *testing.T) {
	basic := "user=" + fakeAWS // 25 bytes: two padding characters
	tests := []struct {
		name   string
		line   string
		rule   string
		secret string
	}{
		{"aws standard padded", "id=" + b64Std(basic), "aws-access-key", fakeAWS},
		{"aws standard unpadded", "id=" + b64StdRaw(basic), "aws-access-key", fakeAWS},
		{"aws url-safe padded", "id=" + b64URL(alphaMarker+basic), "aws-access-key", fakeAWS},
		{"aws url-safe unpadded", "id=" + b64URLRaw(alphaMarker+basic), "aws-access-key", fakeAWS},
		{"github standard", `{"output":"` + b64Std("token="+fakeGitHub) + `"}`, "github-token", fakeGitHub},
		{"anthropic url-safe", `k=` + b64URL(alphaMarker+fakeAnthropic), "anthropic-key", fakeAnthropic},
		{"stripe standard", `k=` + b64Std(fakeStripe), "stripe-key", fakeStripe},
		{"slack url-safe", `k=` + b64URL(alphaMarker+fakeSlack), "slack-token", fakeSlack},
		{"credential inside larger decoded text", "log=" + b64Std("env: X=1\nkey: "+fakeAWS+"\nstatus: ok"), "aws-access-key", fakeAWS},
		{"http basic auth payload", "Authorization: Basic " + b64Std("admin:"+fakeAWS), "aws-access-key", fakeAWS},
		{"kubernetes style yaml", "x=" + b64Std("apiVersion: v1\nusers:\n- user:\n    token: "+fakeSlack+"\n"), "slack-token", fakeSlack},
		{"kubernetes style yaml url-safe", "x=" + b64URL(alphaMarker+"    token: "+fakeSlack+"\n"), "slack-token", fakeSlack},
		{"json string value", "x=" + b64Std(`{"aws_access_key_id":"`+fakeAWS+`"}`), "aws-access-key", fakeAWS},
		{"shortest supported token", "x=" + b64Std(minToken), "slack-token", minToken},
		{"nul byte before token", "x=" + b64Std("\x00\x01 "+fakeAWS), "aws-access-key", fakeAWS},
		{"nul byte after token", "x=" + b64Std(fakeAWS+" \x00\xff"), "aws-access-key", fakeAWS},
		{"invalid utf8 around token", "x=" + b64Std("\xff\xfe "+fakeAWS+" \xc3\x28"), "aws-access-key", fakeAWS},
		{"nul inside a larger binary payload", "x=" + b64Std("\x00binary\x00 "+fakeGitHub+" \x00"), "github-token", fakeGitHub},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findBase64([]byte(tt.line))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Rule.ID != tt.rule || f.Value != tt.secret {
				t.Fatalf("got %s %q, want %s %q", f.Rule.ID, f.Value, tt.rule, tt.secret)
			}
		})
	}
}

func TestBase64VariantsUseDistinctAlphabets(t *testing.T) {
	plain := alphaMarker + "user=" + fakeAWS
	stdPadded, stdRaw := b64Std(plain), b64StdRaw(plain)
	urlPadded, urlRaw := b64URL(plain), b64URLRaw(plain)
	if !strings.ContainsAny(stdPadded, "+/") || strings.ContainsAny(stdPadded, "-_") {
		t.Fatalf("standard alphabet fixture is not standard: %q", stdPadded)
	}
	if !strings.ContainsAny(urlPadded, "-_") || strings.ContainsAny(urlPadded, "+/") {
		t.Fatalf("URL-safe alphabet fixture is not URL-safe: %q", urlPadded)
	}
	if !strings.HasSuffix(stdPadded, "=") || !strings.HasSuffix(urlPadded, "=") {
		t.Fatalf("padded fixtures have no padding: %q %q", stdPadded, urlPadded)
	}
	for _, s := range []string{stdRaw, urlRaw} {
		if strings.Contains(s, "=") {
			t.Fatalf("unpadded fixture has padding: %q", s)
		}
	}
}

func TestFindBase64Offsets(t *testing.T) {
	enc := b64Std("id=" + fakeAWS)
	prefix, suffix := "log: héllo → ", " done"
	line := prefix + enc + suffix
	fs := findBase64([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Start != len(prefix) || f.End != len(prefix)+len(enc) {
		t.Fatalf("offsets = [%d:%d], want [%d:%d]", f.Start, f.End, len(prefix), len(prefix)+len(enc))
	}
	if got := string([]byte(line)[f.Start:f.End]); got != enc {
		t.Fatalf("span = %q, want the whole encoded string %q", got, enc)
	}
}

func TestFindBase64IncludesPaddingInSpan(t *testing.T) {
	enc := b64Std("user=" + fakeAWS) // ends in "=="
	if !strings.HasSuffix(enc, "==") {
		t.Fatalf("fixture has no double padding: %q", enc)
	}
	line := "x=" + enc + ",y"
	fs := findBase64([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	if fs[0].Start != 2 || fs[0].End != 2+len(enc) {
		t.Fatalf("offsets = [%d:%d], want [2:%d]", fs[0].Start, fs[0].End, 2+len(enc))
	}
}

func TestFindBase64MultipleCandidates(t *testing.T) {
	a := b64Std("aws=" + fakeAWS)
	b := b64URL(alphaMarker + "gh=" + fakeGitHub)
	line := "first=" + a + " second=" + b + " third=" + b64Std("sk_live="+fakeStripe)
	fs := findBase64([]byte(line))
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	if fs[0].Rule.ID != "aws-access-key" || fs[1].Rule.ID != "github-token" || fs[2].Rule.ID != "stripe-key" {
		t.Errorf("rules = %s, %s, %s", fs[0].Rule.ID, fs[1].Rule.ID, fs[2].Rule.ID)
	}
	if fs[0].Start >= fs[1].Start || fs[1].Start >= fs[2].Start {
		t.Errorf("findings not in order: %+v", fs)
	}
}

func TestFindBase64Ignores(t *testing.T) {
	tests := []struct {
		name string
		line string
	}{
		{"ordinary text", `{"output":"nothing here, just a log line with words and numbers 12345"}`},
		{"valid base64 without credentials", b64Std("hello world, this is ordinary text with no secrets at all")},
		{"invalid base64 length", strings.Repeat("A", 21)},
		{"incorrect padding", strings.TrimSuffix(b64Std("id="+fakeAWS), "=") + "=="},
		{"excess padding", b64Std("user="+fakeAWS) + "="},
		{"mixed alphabets", strings.Repeat("A", 10) + "+" + strings.Repeat("B", 9) + "_" + strings.Repeat("C", 4)},
		{"placeholder credential", b64Std("OPENAI_API_KEY=sk-proj-your-key-goes-here-example-xxxxxxxxxxxxxxxxxxxxxxxx")},
		{"nested base64", b64Std(b64Std("id=" + fakeAWS))},
		{"nested base64 url-safe", b64URL(alphaMarker + b64Std("id="+fakeAWS))},
		{"non-token rule", b64Std("    token: " + fakeKubeTok)},
		{"binary payload without credentials", b64Std(string(deterministicBinary(3000)))},
		{"large deterministic random binary", b64Std(string(deterministicBinary(48 << 10)))},
		{"large deterministic random base64", deterministicBase64(48 << 10)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := findBase64([]byte(tt.line)); len(got) != 0 {
				t.Fatalf("got %+v, want nothing", got)
			}
		})
	}
}

func TestFindBase64SizeLimit(t *testing.T) {
	filler := strings.Repeat("a", 100)
	// 49152 decoded bytes encode to exactly 65536 bytes with no padding.
	exact := filler + " " + fakeAWS + " "
	exact += strings.Repeat("a", 49152-len(exact))
	encExact := b64Std(exact)
	if len(encExact) != maxBase64Size {
		t.Fatalf("fixture encodes to %d bytes, want %d", len(encExact), maxBase64Size)
	}
	if got := findBase64([]byte("x=" + encExact)); len(got) != 1 {
		t.Fatalf("candidate of exactly the limit: got %+v, want 1 finding", got)
	}

	over := filler + " " + fakeAWS + " "
	over += strings.Repeat("a", 49155-len(over))
	encOver := b64Std(over)
	if len(encOver) <= maxBase64Size {
		t.Fatalf("fixture encodes to %d bytes, want over %d", len(encOver), maxBase64Size)
	}
	// The oversized candidate is skipped as a whole; the next one still works.
	suffix := b64Std("id=" + fakeAWS)
	fs := findBase64([]byte("x=" + encOver + " y=" + suffix))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want only the candidate after the oversized one: %+v", len(fs), fs)
	}
	if fs[0].Start != len("x=")+len(encOver)+len(" y=") {
		t.Errorf("finding offset = %d, want the valid candidate", fs[0].Start)
	}
}

func TestFindBase64MalformedThenValid(t *testing.T) {
	bad := strings.Repeat("A", 20) + "=" // padding on a complete group
	good := b64Std("id=" + fakeAWS)
	fs := findBase64([]byte(bad + " " + good))
	if len(fs) != 1 || fs[0].Rule.ID != "aws-access-key" {
		t.Fatalf("got %+v, want only the valid candidate", fs)
	}
	if fs[0].Start != len(bad)+1 {
		t.Errorf("Start = %d, want %d", fs[0].Start, len(bad)+1)
	}
	// An '=' that cannot pad the run ends it, so the runs are read apart.
	fs = findBase64([]byte(strings.Repeat("A", 22) + "=" + strings.Repeat("B", 22)))
	if len(fs) != 0 {
		t.Fatalf("got %+v, want nothing for padding in the middle of a run", fs)
	}
}

func TestFindBase64OneFindingPerCandidate(t *testing.T) {
	decoded := fakeAWS + " " + fakeGitHub
	line := b64Std(decoded)
	fs := findBase64([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want one per encoded string: %+v", len(fs), fs)
	}
	// Deterministic: the decoded match that starts first wins.
	if fs[0].Rule.ID != "aws-access-key" || fs[0].Value != fakeAWS {
		t.Fatalf("got %s %q, want the earlier decoded match", fs[0].Rule.ID, fs[0].Value)
	}
	if fs[0].Start != 0 || fs[0].End != len(line) {
		t.Errorf("offsets = [%d:%d], want [0:%d]", fs[0].Start, fs[0].End, len(line))
	}
}

func TestRedactBase64Candidate(t *testing.T) {
	enc := b64Std("id=" + fakeAWS)
	line := `{"output":"` + enc + `","ok":true}`
	if !json.Valid([]byte(line)) {
		t.Fatal("fixture is not valid JSON")
	}
	fs := findBase64([]byte(line))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	out := string(Redact([]byte(line), fs))
	want := `{"output":"[REDACTED:aws-access-key]","ok":true}`
	if out != want {
		t.Errorf("Redact = %q, want %q", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("redacted line is not valid JSON: %s", out)
	}
	if strings.Contains(out, enc) || strings.Contains(out, fakeAWS) {
		t.Errorf("redacted line still holds the secret: %s", out)
	}
}

func TestFindBase64Assignments(t *testing.T) {
	enc := b64Std("token=" + fakeGitHub)
	awsEnc := b64Std(fakeAWS)
	tests := []struct {
		name, line string
	}{
		{"assignment", "GITHUB_TOKEN=" + enc},
		{"quoted assignment", `GITHUB_TOKEN="` + enc + `"`},
		{"yaml value", "kind: Secret\ndata:\n  token: " + enc + "\n"},
		{"http basic authorization", "Authorization: Basic " + b64Std("admin:"+fakeAWS)},
		{"two letter key", "id=" + awsEnc},
		{"key whose length fits padding", "api_key=" + awsEnc},
		{"long underscore key", "AWS_SECRET_ACCESS_KEY=" + awsEnc},
		{"value in json", `{"data":"` + enc + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findBase64([]byte(tt.line))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
		})
	}
}

func TestFindBase64RejectsInvalidTrailingBits(t *testing.T) {
	payload := fakeAWS + "!a" // 22 bytes: two padding characters
	good := b64Std(payload)
	if !strings.HasSuffix(good, "==") {
		t.Fatalf("fixture has no double padding: %q", good)
	}
	core := good[:len(good)-2]
	// The last core character holds the low data bits and two padding bits.
	// Raising it by one keeps the decoded bytes and breaks the padding bits.
	bad := core[:len(core)-1] + string(core[len(core)-1]+1) + "=="
	loose, err := base64.StdEncoding.DecodeString(bad)
	if err != nil || string(loose) != payload {
		t.Fatalf("fixture changed the payload: %q, %v", loose, err)
	}
	if got := findBase64([]byte("x=" + bad)); len(got) != 0 {
		t.Fatalf("got %+v, want nothing for invalid trailing bits", got)
	}
	if got := findBase64([]byte("x=" + good)); len(got) != 1 {
		t.Fatalf("got %+v, want the valid candidate", got)
	}
}

func TestFindBase64OversizedIsNotSplit(t *testing.T) {
	// 21 bytes encode to 28 characters with no padding.
	frag := b64StdRaw(fakeAWS + "!")
	if len(frag) != 28 {
		t.Fatalf("fixture is %d bytes, want 28", len(frag))
	}
	// The run continues past the limit, so it is one oversized candidate.
	big := frag + strings.Repeat("A", maxBase64Size)
	if got := findBase64([]byte(big)); len(got) != 0 {
		t.Fatalf("got %+v, want nothing from a fragment of an oversized candidate", got)
	}
	if got := findBase64([]byte(frag)); len(got) != 1 {
		t.Fatalf("got %+v, want the same bytes under the limit to be found", got)
	}
}

// deterministicBinary returns pseudorandom bytes, including NUL bytes.
func deterministicBinary(n int) []byte {
	rnd := rand.New(rand.NewSource(42))
	b := make([]byte, n)
	rnd.Read(b)
	return b
}

// deterministicBase64 returns pseudorandom base64 text of exactly n bytes.
func deterministicBase64(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	rnd := rand.New(rand.NewSource(7))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rnd.Intn(len(alphabet))]
	}
	return string(b)
}

var benchBase64Sink []Finding

func BenchmarkFindBase64(b *testing.B) {
	cred := "id=" + fakeAWS
	one := []byte(b64Std(cred))
	var candidates strings.Builder
	for candidates.Len() < 48<<10 {
		candidates.WriteString(b64Std("v=" + fakeAWS))
		candidates.WriteString(" ")
	}
	inputs := []struct {
		name string
		data []byte
	}{
		{"ordinary_text", []byte(strings.Repeat("ordinary log text with words 12345 - ", 1400))},
		{"valid_base64_no_secrets", []byte(b64Std(strings.Repeat("ordinary log text without any secrets ", 1200)))},
		{"valid_base64_with_secret", one},
		{"large_random_base64", []byte(deterministicBase64(48 << 10))},
		{"oversized_candidate", []byte(b64Std(strings.Repeat("a", 70<<10)))},
		{"candidate_heavy", []byte(candidates.String())},
	}
	for _, in := range inputs {
		data := in.data
		b.Run(in.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				benchBase64Sink = findBase64(data)
			}
		})
	}
}
