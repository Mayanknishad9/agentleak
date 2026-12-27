package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// hookInput is the part of Claude Code's hook input that agentleak uses.
type hookInput struct {
	Event      string `json:"hook_event_name"`
	Transcript string `json:"transcript_path"`
}

// hookState remembers how far each log was read and which secrets were
// already reported, by fingerprint, so one leak gives one warning.
type hookState struct {
	Offsets map[string]int64 `json:"offsets"`
	Seen    map[string]bool  `json:"seen"`
}

// runHook is called by the Claude Code plugin. On Stop it warns about secrets
// that the session's logs gained since the last turn. It never returns 2,
// because Claude Code treats that as "keep working".
func runHook(in io.Reader, out io.Writer, dir string) int {
	p, _ := ignorePath()
	return runHookWithIgnore(in, out, dir, p)
}

func runHookWithIgnore(in io.Reader, out io.Writer, dir, ignoreFile string) int {
	var h hookInput
	if err := json.NewDecoder(in).Decode(&h); err != nil {
		fmt.Fprintln(os.Stderr, "agentleak: bad hook input:", err)
		return 1
	}
	if h.Transcript == "" {
		return 0
	}
	entries, err := loadIgnored(ignoreFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentleak: can't read ignore list:", err)
	}
	ignored := ignoredSet(entries)
	// shortcut: one small state file per session is never deleted, clean up if they pile up.
	statePath := filepath.Join(dir, fingerprint([]byte(h.Transcript))+".json")
	if h.Event == "SessionStart" {
		os.Remove(statePath) // a resumed session is checked again in full
		return 0
	}
	st := hookState{}
	if b, err := os.ReadFile(statePath); err == nil {
		json.Unmarshal(b, &st) // an unreadable state only means a full scan
	}
	if st.Offsets == nil {
		st.Offsets = map[string]int64{}
	}
	if st.Seen == nil {
		st.Seen = map[string]bool{}
	}

	var found []string
	for _, p := range sessionFiles(h.Transcript) {
		next, err := scanFrom(p, st.Offsets[p], func(f Finding) {
			key := fingerprint([]byte(f.Value))
			if ignored[key] || st.Seen[key] {
				return
			}
			st.Seen[key] = true
			found = append(found, f.Rule.Name+" "+Mask(f.Value))
		})
		if err == nil {
			st.Offsets[p] = next
		}
	}
	if len(found) > 0 {
		json.NewEncoder(out).Encode(map[string]string{"systemMessage": fmt.Sprintf(
			"agentleak: %d secret(s) saved in this session's log: %s. Rotate them, then close the session and run \"agentleak fix\".",
			len(found), strings.Join(found, ", "))})
	}
	b, err := json.Marshal(st)
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err == nil {
		err = os.WriteFile(statePath, b, 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentleak: can't save hook state:", err)
	}
	return 0
}

// sessionFiles lists the transcript and the files Claude Code keeps beside it
// in a folder named after the session: subagent logs and large tool results.
func sessionFiles(transcript string) []string {
	files := []string{transcript}
	filepath.WalkDir(strings.TrimSuffix(transcript, ".jsonl"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && p != transcript {
			files = append(files, p)
		}
		return nil
	})
	return files
}

// scanFrom scans a log from offset and returns where the next scan starts. A
// last line without a newline is scanned now and again next time, because the
// agent may still be writing it.
func scanFrom(path string, offset int64, fn func(Finding)) (int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		return offset, err
	}
	defer fh.Close()
	info, err := fh.Stat()
	if err != nil {
		return offset, err
	}
	if info.Size() < offset {
		offset = 0 // the file was rewritten
	}
	if _, err := fh.Seek(offset, io.SeekStart); err != nil {
		return offset, err
	}
	r := bufio.NewReaderSize(fh, 1<<20)
	if head, _ := r.Peek(8192); isBinary(head) {
		return offset, nil
	}
	for {
		line, err := readRecord(r)
		for _, f := range FindLine(line) {
			fn(f)
		}
		if errors.Is(err, io.EOF) {
			return offset, nil
		}
		if err != nil {
			return offset, err
		}
		offset += int64(len(line))
	}
}

// fingerprint is a sha256 prefix: it identifies a value without storing it.
func fingerprint(v []byte) string {
	sum := sha256.Sum256(v)
	return hex.EncodeToString(sum[:])[:12]
}

// hookDir is where the plugin keeps its state between turns.
func hookDir() string {
	if d := os.Getenv("CLAUDE_PLUGIN_DATA"); d != "" {
		return d
	}
	d, err := os.UserCacheDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "agentleak")
}
