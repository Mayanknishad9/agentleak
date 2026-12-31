package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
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
	Warned  map[string]bool  `json:"warned"` // logs already reported as unreadable in this session
}

// runHook is called by the Claude Code plugin. On Stop it warns about secrets
// that the session's logs gained since the last turn. It never returns 2,
// because Claude Code treats that as "keep working".
func runHook(in io.Reader, out io.Writer, dir string) int {
	var h hookInput
	if err := json.NewDecoder(in).Decode(&h); err != nil {
		fmt.Fprintln(os.Stderr, "agentleak: bad hook input:", err)
		return 1
	}
	if h.Transcript == "" {
		return 0
	}
	statePath := filepath.Join(dir, fingerprint([]byte(h.Transcript))+".json")
	if h.Event == "SessionStart" {
		os.Remove(statePath) // a resumed session is checked again in full
		pruneState(dir)      // and the sessions that are not coming back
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
	if st.Warned == nil {
		st.Warned = map[string]bool{}
	}

	var found, unread []string
	for _, p := range sessionFiles(h.Transcript) {
		next, err := scanFrom(p, st.Offsets[p], func(f Finding) {
			if key := fingerprint([]byte(f.Value)); !st.Seen[key] {
				st.Seen[key] = true
				found = append(found, f.Rule.Name+" "+Mask(f.Value))
			}
		})
		if err != nil {
			// A log the agent has not written yet is not a failure.
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			// One warning per log and session: the user cannot act on a repeat,
			// and the reason alone is enough to fix it.
			if key := fingerprint([]byte(p)); !st.Warned[key] {
				st.Warned[key] = true
				unread = append(unread, filepath.Base(p)+" ("+ReadError{Path: p, Err: err}.reason()+")")
			}
			continue
		}
		st.Offsets[p] = next
	}
	var msgs []string
	if len(found) > 0 {
		msgs = append(msgs, fmt.Sprintf(
			"agentleak: %d secret(s) saved in this session's log: %s. Rotate them, then close the session and run \"agentleak fix\".",
			len(found), strings.Join(found, ", ")))
	}
	if len(unread) > 0 {
		msgs = append(msgs, fmt.Sprintf(
			"agentleak: could not read %s, so it was not checked for secrets.",
			strings.Join(unread, ", ")))
	}
	if len(msgs) > 0 {
		json.NewEncoder(out).Encode(map[string]string{"systemMessage": strings.Join(msgs, "\n")})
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

// stateFile is the name of one session's state: a fingerprint, as a file.
var stateFile = regexp.MustCompile(`^[0-9a-f]{12}\.json$`)

// stateAge is how long a session's state is kept after its last turn.
const stateAge = 30 * 24 * time.Hour

// pruneState deletes the state of sessions that have not been used for a
// month. It removes only names this program makes, because without the
// plugin's own folder the state folder is a cache folder shared with others,
// and a file it cannot remove must not stop the hook.
func pruneState(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-stateAge)
	for _, e := range entries {
		if !e.Type().IsRegular() || !stateFile.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		os.Remove(filepath.Join(dir, e.Name()))
	}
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
	r, err := newLogReader(fh, offset)
	if err != nil {
		return offset, err
	}
	if head, _ := r.Peek(8192); isBinary(head) {
		return offset, nil
	}
	offset = r.start
	start, pos := offset, offset
	var prev []byte
	var own, ord []Finding
	cursor := 0
	hasPrev := false
	// Keep the last record, and the one before an incomplete last record, so
	// the next run can pair it with bytes appended later. This scans at most
	// two records again.
	var lastStart, beforeLastStart int64
	var haveLast, lastComplete bool
	mark := func(recStart int64, complete bool) {
		if haveLast {
			beforeLastStart = lastStart
		} else {
			beforeLastStart = recStart
		}
		lastStart, haveLast, lastComplete = recStart, true, complete
	}
	commit := func() int64 {
		switch {
		case !haveLast:
			return start
		case lastComplete:
			return lastStart
		default:
			return beforeLastStart
		}
	}
	for {
		recStart := pos
		line, err := readRecord(r.Reader)
		pos += r.size(line)
		lineOwn, lineOrd := recordFindings(line)
		if !hasPrev {
			prev, own, ord, hasPrev = line, lineOwn, lineOrd, true
		} else {
			kept, skip := planRecord(prev, own, boundaryFindings(prev, line, ord, lineOrd), cursor)
			for _, f := range kept {
				fn(f)
			}
			prev, own, ord, cursor = line, lineOwn, lineOrd, skip
		}
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				mark(recStart, false)
				kept, _ := planRecord(prev, own, nil, cursor)
				for _, f := range kept {
					fn(f)
				}
			}
			return commit(), nil
		}
		if err != nil {
			return start, err
		}
		mark(recStart, true)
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
