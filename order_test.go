package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Map iteration order is random in Go, so each check is repeated.
const orderRuns = 20

func TestFixListsKeptFilesInOrder(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"e", "c", "a", "d", "b"} {
		writeLog(t, filepath.Join(home, ".claude", "file-history", name), fakeToken())
	}
	for range orderRuns {
		var out, errOut bytes.Buffer
		runFixTo(home, nil, false, true, false, false, strings.NewReader(""), &out, &errOut)
		var got []string
		for _, line := range strings.Split(out.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, "Not redacted: "); ok {
				path, _, _ := strings.Cut(rest, ": ")
				got = append(got, path)
			}
		}
		if len(got) != 5 || !slices.IsSorted(got) {
			t.Fatalf("want 5 files sorted by path, got %q", got)
		}
	}
}

func TestDashboardListsSkippedFilesInOrder(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"e", "c", "a", "d", "b"} {
		writeLog(t, filepath.Join(home, ".claude", "projects", "p", name+".jsonl"), fakeToken())
	}
	s := &server{ctx: t.Context(), home: home}
	s.scan()
	var fingerprints []string
	for fp := range s.byKey {
		fingerprints = append(fingerprints, fp)
	}
	body, err := json.Marshal(map[string]any{"fingerprints": fingerprints})
	if err != nil {
		t.Fatal(err)
	}
	for range orderRuns {
		r := httptest.NewRequest(http.MethodPost, "/api/fix", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleFix(w, r)
		var res struct {
			Skipped []string `json:"skipped"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
		if len(res.Skipped) != 5 || !slices.IsSorted(res.Skipped) {
			t.Fatalf("want 5 files sorted by path, got %q", res.Skipped)
		}
	}
}
