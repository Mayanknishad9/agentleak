package main

import (
	"strings"
	"testing"
	"testing/fstest"
)

// Every rule file carries its own examples; this runs them all. A new rule
// is tested the moment its YAML file is added.
func TestRuleExamples(t *testing.T) {
	if len(ruleDefs) == 0 {
		t.Fatal("no rules loaded")
	}
	for _, d := range ruleDefs {
		t.Run(d.ID, func(t *testing.T) {
			for _, ex := range d.Examples.Match {
				text, want := expandExample(ex.Text), expandExample(ex.Secret)
				var got []string
				for _, f := range FindLine([]byte(text)) {
					if f.Rule.ID == d.ID {
						got = append(got, f.Value)
					}
				}
				if len(got) != 1 || got[0] != want {
					t.Errorf("match %q: got %q, want [%q]", ex.Text, got, want)
				}
			}
			for _, ig := range d.Examples.Ignore {
				for _, f := range FindLine([]byte(expandExample(ig))) {
					if f.Rule.ID == d.ID {
						t.Errorf("ignore %q: matched %q", ig, f.Value)
					}
				}
			}
		})
	}
}

// Example files must never hold a string that looks like a live key, or
// GitHub push protection (and every scanner) would flag this repository.
func TestRuleFilesHoldNoRealLookingSecrets(t *testing.T) {
	for _, d := range ruleDefs {
		for _, ex := range d.Examples.Match {
			raw := ex.Text + "\n" + ex.Secret
			for _, f := range FindLine([]byte(raw)) {
				if f.Rule.ID != "db-url-password" && f.Rule.ID != "kubeconfig-credential" {
					t.Errorf("%s: example %q contains a detectable %s without expansion; split the prefix with ${}", d.ID, ex.Text, f.Rule.ID)
				}
			}
		}
	}
}

func TestLoadRulesRejectsBadFiles(t *testing.T) {
	good := "id: x-key\nname: X key\nseverity: high\nkeywords: [xk_]\ntoken: true\npattern: 'xk_[a-z]{10}'\nexamples:\n  match:\n    - text: 'k=xk_abcdefghij'\n      secret: 'xk_abcdefghij'\n"
	tests := []struct {
		name, file, body, wantErr string
	}{
		{"valid", "x-key.yaml", good, ""},
		{"file name differs from id", "other.yaml", good, "file name must be x-key.yaml"},
		{"unknown field", "x-key.yaml", good + "colour: red\n", "field colour not found"},
		{"dot_within without token", "x-key.yaml", strings.Replace(good, "token: true", "dot_within: 5", 1), "dot_within"},
		{"bad severity", "x-key.yaml", strings.Replace(good, "high", "urgent", 1), "severity"},
		{"no keywords", "x-key.yaml", strings.Replace(good, "keywords: [xk_]\n", "", 1), "keyword"},
		{"bad regex", "x-key.yaml", strings.Replace(good, "[a-z]{10}", "[a-z{10}", 1), "pattern"},
		{"no examples", "x-key.yaml", good[:strings.Index(good, "examples:")], "examples.match"},
		{"group out of range", "x-key.yaml", good + "secret_group: 2\n", "secret_group"},
		{"bad id", "X_Key.yaml", strings.Replace(good, "id: x-key", "id: X_Key", 1), "lower-case"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, rs, err := loadRules(fstest.MapFS{"rules/" + tt.file: {Data: []byte(tt.body)}}, "rules")
			if tt.wantErr == "" {
				if err != nil || len(rs) != 1 {
					t.Fatalf("got %v, %d rules", err, len(rs))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestAdapters(t *testing.T) {
	if len(adapters) < 5 {
		t.Fatalf("only %d adapters loaded", len(adapters))
	}
	_, err := loadAdapters(fstest.MapFS{"adapters/a.yaml": {Data: []byte("id: a\nname: A\npaths:\n  - /etc/a\n")}}, "adapters")
	if err == nil || !strings.Contains(err.Error(), "must start with ~/") {
		t.Fatalf("absolute path accepted: %v", err)
	}
}

func TestExpandPath(t *testing.T) {
	t.Setenv("AGENTLEAK_TEST_DIR", "/data")
	if got := expandPath("/home/me", "~/.claude/projects"); !strings.HasSuffix(strings.ReplaceAll(got, "\\", "/"), "/home/me/.claude/projects") {
		t.Errorf("~ path = %q", got)
	}
	if got := expandPath("/home/me", "$AGENTLEAK_TEST_DIR/logs"); strings.ReplaceAll(got, "\\", "/") != "/data/logs" {
		t.Errorf("env path = %q", got)
	}
}
