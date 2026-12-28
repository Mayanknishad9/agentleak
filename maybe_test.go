package main

import (
	"path/filepath"
	"testing"
)

func TestFindMaybe(t *testing.T) {
	random := "q7Zt" + "Lx2VbN9m" + "Rk4WcY8d"
	hex := "9f2c" + "71ab" + "e04d" + "5836" + "c1f7" + "0b9e" + "a2d4" + "8673"
	for _, tc := range []struct{ name, line, want string }{
		{"env", "ACME_API_KEY=" + random, random},
		{"json in a json log", `{"o":"{\"client_secret\": \"` + random + `\"}"}`, random},
		{"yaml", "password: " + random, random},
		{"hex", "SESSION_SECRET='" + hex + "'", hex},
		{"bearer header", "Authorization: Bearer " + random, random},
		{"jwt", "token: " + rep("aB3x", 8) + "." + rep("Zq9w", 8), rep("aB3x", 8) + "." + rep("Zq9w", 8)},
		{"known rule wins", "GITHUB_TOKEN=" + fakeGitHub, ""},
		{"known rule inside", "SECRET=x1:" + fakeGitHub, ""},
		{"code", "token = process.env.GITHUB_TOKEN_2", ""},
		{"number", "max_tokens: 1234567890123456", ""},
		{"words", "password: correct-horse-battery", ""},
		{"placeholder", "API_KEY=your-key-goes-here-123", ""},
		{"short", "token=abc123", ""},
		{"plain key", "cache_key: " + random, ""},
		{"other name", "commit: " + hex, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			for _, f := range findMaybe([]byte(tc.line), FindLine([]byte(tc.line))) {
				got += f.Value
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestScanMaybe(t *testing.T) {
	random := "q7Zt" + "Lx2VbN9m" + "Rk4WcY8d"
	home := t.TempDir()
	log := filepath.Join(home, ".claude", "projects", "p", "s.jsonl")
	writeLog(t, log, "API_KEY="+random+"\n")
	t.Cleanup(func() { showMaybe = false })

	if got := runScan(home, nil, false, true); got != 0 {
		t.Errorf("a guess changed the exit status to %d", got)
	}
	all, _, _ := Scan(Discover(home, nil))
	if leaks, maybe := splitMaybe(all); len(leaks) != 0 || len(maybe) != 1 {
		t.Fatalf("got %d leaks and %d guesses, want 0 and 1", len(leaks), len(maybe))
	}

	runScan(home, nil, false, false)
	if all, _, _ := Scan(Discover(home, nil)); len(all) != 0 {
		t.Errorf("a plain scan listed a guess: %+v", all[0])
	}

	// The same value found by a rule and by a guess is one confirmed leak.
	guess := &Leak{RuleID: "maybe", Fingerprint: "a"}
	real := &Leak{RuleID: "github-token", Fingerprint: "a"}
	if leaks, maybe := splitMaybe([]*Leak{guess, real}); len(leaks) != 1 || leaks[0] != real || len(maybe) != 0 {
		t.Errorf("got %d leaks and %d guesses, want the real one only", len(leaks), len(maybe))
	}
}
