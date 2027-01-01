package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

func scanSequentialReference(files []File) ([]*Leak, int, int64) {
	byKey := map[string]*Leak{}
	var scanned int
	var size int64
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			continue
		}
		err = ScanFile(file.Path, func(f Finding) {
			key := fingerprint([]byte(f.Value))
			l := byKey[key]
			if l == nil {
				l = &Leak{
					RuleID:      f.Rule.ID,
					Name:        f.Rule.Name,
					Severity:    f.Rule.Severity,
					RotateURL:   f.Rule.RotateURL,
					Masked:      Mask(f.Value),
					Fingerprint: key,
				}
				byKey[key] = l
			}
			l.Count++
			l.Agents = addOnce(l.Agents, file.Agent)
			l.Files = addOnce(l.Files, file.Path)
			if info.ModTime().After(l.LastSeen) {
				l.LastSeen = info.ModTime()
			}
		})
		if err == nil {
			scanned++
			size += file.Size
		}
	}
	var leaks []*Leak
	for _, l := range byKey {
		leaks = append(leaks, l)
	}
	sort.Slice(leaks, func(i, j int) bool {
		if si, sj := severities[leaks[i].Severity], severities[leaks[j].Severity]; si != sj {
			return si < sj
		}
		if !leaks[i].LastSeen.Equal(leaks[j].LastSeen) {
			return leaks[i].LastSeen.After(leaks[j].LastSeen)
		}
		if leaks[i].Fingerprint != leaks[j].Fingerprint {
			return leaks[i].Fingerprint < leaks[j].Fingerprint
		}
		return leaks[i].RuleID < leaks[j].RuleID
	})
	return leaks, scanned, size
}

func TestScanParallelMatchesSequentialAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	sharedTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Synthetic GitHub-shaped tokens (no "example" placeholder text).
	tok1 := "ghp_" + "A1b2C3d4E5f6G7h8J9k0L1m2N3o4P5q6R7s8"
	tok2 := "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2"

	fixtures := []struct {
		name    string
		agent   string
		content string
	}{
		{"a.log", "agent-a", "token=" + tok1 + "\n"},
		{"b.log", "agent-b", "token=" + tok2 + "\n"},
		{"c.log", "agent-c", "token=" + tok1 + "\n"},
		{"d.log", "agent-d", "clean line\n"},
	}

	var files []File
	for _, fx := range fixtures {
		p := filepath.Join(dir, fx.name)
		if err := os.WriteFile(p, []byte(fx.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, sharedTime, sharedTime); err != nil {
			t.Fatal(err)
		}
		files = append(files, File{
			Path:  p,
			Agent: fx.agent,
			Size:  int64(len(fx.content)),
		})
	}

	wantLeaks, wantScanned, wantSize := scanSequentialReference(files)
	if len(wantLeaks) == 0 {
		t.Fatal("expected non-empty baseline leaks from synthetic fixtures")
	}

	for run := 0; run < 5; run++ {
		gotLeaks, gotScanned, gotSize := Scan(files)
		if len(gotLeaks) == 0 {
			t.Fatalf("run %d: expected non-empty leaks", run)
		}
		if gotScanned != wantScanned || gotSize != wantSize {
			t.Fatalf("run %d: scanned/size mismatch got=(%d,%d) want=(%d,%d)", run, gotScanned, gotSize, wantScanned, wantSize)
		}
		if !reflect.DeepEqual(gotLeaks, wantLeaks) {
			t.Fatalf("run %d: leaks mismatch got=%+v want=%+v", run, gotLeaks, wantLeaks)
		}
	}
}

func TestScanPreservesPartialFindingsOnReadError(t *testing.T) {
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "good.log")
	badDir := filepath.Join(dir, "not_a_file")
	if err := os.Mkdir(badDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tok := "ghp_" + "M1n2B3v4C5x6Z7l8K9j0H1g2F3d4S5a6P7o8"
	content := "token=" + tok + "\n"
	if err := os.WriteFile(goodFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	leaks, scanned, _ := Scan([]File{
		{Path: goodFile, Agent: "agent-good", Size: int64(len(content))},
		{Path: badDir, Agent: "agent-bad", Size: 0},
	})
	if len(leaks) == 0 {
		t.Fatal("expected findings from good.log to be preserved when bad entry fails")
	}
	if scanned != 1 {
		t.Fatalf("expected scanned=1, got %d", scanned)
	}
}

type failingAfterFirstRead struct {
	firstChunk []byte
	err        error
	sent       bool
}

func (r *failingAfterFirstRead) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.firstChunk)
		return n, nil
	}
	return 0, r.err
}

func TestScanReaderPreservesPartialFindingsOnMidFileError(t *testing.T) {
	tok := "ghp_" + "M1n2B3v4C5x6Z7l8K9j0H1g2F3d4S5a6P7o8"
	reader := &failingAfterFirstRead{
		firstChunk: []byte("token=" + tok + "\n"),
		err:        io.ErrUnexpectedEOF,
	}

	var findings []Finding
	err := scanReader("mid-fail.log", bufio.NewReader(reader), func(f Finding) {
		findings = append(findings, f)
	})
	if err == nil {
		t.Fatal("expected read error after partial read, got nil")
	}
	if len(findings) == 0 {
		t.Fatal("expected finding before read error to be preserved")
	}
}
