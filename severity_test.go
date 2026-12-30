package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSeverityFilter(t *testing.T) {
	home := t.TempDir()

	var content strings.Builder
	for _, rule := range ruleDefs {
		for _, example := range rule.Examples.Match {
			content.WriteString(expandExample(example.Text))
			content.WriteByte('\n')
		}
	}

	path := writeLog(t, filepath.Join(home, "severity.log"), content.String())

	var baselineOut, baselineErr bytes.Buffer
	if code := runScanTo(home, []string{path}, false, true, false,
		"low", &baselineOut, &baselineErr); code != 1 {
		t.Fatalf("baseline exit = %d, want 1", code)
	}

	var baseline []*Leak
	if err := json.Unmarshal(baselineOut.Bytes(), &baseline); err != nil {
		t.Fatal(err)
	}

	for _, severity := range []string{"critical", "high", "medium", "low"} {
		t.Run(severity, func(t *testing.T) {
			var out, errOut bytes.Buffer
			wantCount := 0

			for _, leak := range baseline {
				if severities[leak.Severity] <= severities[severity] {
					wantCount++
				}
			}

			wantCode := 0
			if wantCount > 0 {
				wantCode = 1
			}

			code := runScanTo(home, []string{path}, false, true, false,
				severity, &out, &errOut)

			if code != wantCode {
				t.Errorf("exit = %d, want %d", code, wantCode)
			}

			var leaks []*Leak
			if err := json.Unmarshal(out.Bytes(), &leaks); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			if len(leaks) != wantCount {
				t.Errorf("findings = %d, want %d", len(leaks), wantCount)
			}

			for _, leak := range leaks {
				if severities[leak.Severity] > severities[severity] {
					t.Errorf("unexpected severity %q", leak.Severity)
				}
			}

			hidden := len(baseline) - wantCount
			if hidden > 0 {
				want := fmt.Sprintf("%d finding(s) hidden", hidden)
				if !strings.Contains(errOut.String(), want) {
					t.Errorf("stderr missing %q", want)
				}

				out.Reset()
				errOut.Reset()

				code = runScanTo(home, []string{path}, false, false,
					false, severity, &out, &errOut)

				if code != wantCode {
					t.Errorf("text exit = %d, want %d", code, wantCode)
				}

				if !strings.Contains(out.String(), want) {
					t.Errorf("stdout missing %q", want)
				}

				if strings.Contains(errOut.String(), want) {
					t.Error("hidden count unexpectedly written to stderr")
				}
			}
		})
	}
}

func TestScanInvalidSeverity(t *testing.T) {
	var out, errOut bytes.Buffer

	code := runScanTo(t.TempDir(), nil, false, false, false,
		"invalid", &out, &errOut)

	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	for _, severity := range []string{"critical", "high", "medium", "low"} {
		if !strings.Contains(errOut.String(), severity) {
			t.Errorf("error missing allowed severity %q", severity)
		}
	}

	if out.Len() != 0 {
		t.Error("invalid severity should not produce a scan report")
	}
}

func TestScanSeverityAllHidden(t *testing.T) {
	home := t.TempDir()

	var content string
	for _, rule := range ruleDefs {
		if rule.Severity == "high" || rule.Severity == "medium" {
			content = expandExample(rule.Examples.Match[0].Text)
			break
		}
	}
	if content == "" {
		t.Fatal("no high- or medium-severity rule example available")
	}

	path := writeLog(t, filepath.Join(home, "noncritical.log"), content+"\n")

	var out, errOut bytes.Buffer

	code := runScanTo(home, []string{path}, false, true, false,
		"low", &out, &errOut)
	if code != 1 {
		t.Fatalf("unfiltered exit = %d, want 1", code)
	}

	out.Reset()
	errOut.Reset()

	code = runScanTo(home, []string{path}, false, true, false,
		"critical", &out, &errOut)

	if code != 0 {
		t.Errorf("filtered exit = %d, want 0", code)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Errorf("expected empty JSON array, got %s", out.String())
	}
	if !strings.Contains(errOut.String(), "finding(s) hidden") {
		t.Error("missing hidden findings notice")
	}

	out.Reset()
	errOut.Reset()

	code = runScanTo(home, []string{path}, false, false, false,
		"critical", &out, &errOut)

	if code != 0 {
		t.Errorf("text exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "No findings at severity critical or higher") {
		t.Error("missing filtered clean-result message")
	}

	out.Reset()
	errOut.Reset()

	code = runScanTo(home,
		[]string{path, filepath.Join(home, "missing.log")},
		false, true, false, "critical", &out, &errOut)

	if code != 2 {
		t.Errorf("incomplete scan exit = %d, want 2", code)
	}
}
