package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errSnapshot is returned by RedactFile for a file snapshot that /rewind can restore.
var errSnapshot = errors.New("/rewind restores your files from it, so a redacted copy would overwrite the real file. Delete it if you don't need to rewind that session")

// errVSCodeChat is returned by RedactFile for a VS Code chat session.
var errVSCodeChat = errors.New("VS Code keeps open chats in memory and can write the secret back. Delete the chat in VS Code and rotate the key")

// errWSL is returned by RedactFile for a file in WSL.
var errWSL = errors.New("replacing it from Windows would change its Linux owner and permissions. Run agentleak inside WSL to redact it")

// reportOnly returns why a file is scanned but never rewritten, or nil.
func reportOnly(path string) error {
	if isChatDB(path) {
		return errDatabase
	}
	if strings.Contains(filepath.ToSlash(path), "/file-history/") || strings.EqualFold(filepath.Base(path), "rewind_points.jsonl") {
		return errSnapshot
	}
	if isVSCodeChat(path) {
		return errVSCodeChat
	}
	if distro, _ := splitWSLPath(path); distro != "" {
		return errWSL
	}
	return nil
}

// isVSCodeChat reports whether path is in a folder where VS Code saves chats.
// A --path can be relative, so the folder's name may not be in path itself.
func isVSCodeChat(path string) bool {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	dir := filepath.Base(filepath.Dir(path))
	return strings.EqualFold(dir, "chatSessions") || strings.EqualFold(dir, "emptyWindowChatSessions")
}

// RedactFile rewrites a file with every secret replaced, and returns how
// many it replaced. It writes a temporary file next to the original and
// renames it over the original only after a complete, flushed write, so an
// interrupted run never leaves a half-written transcript. Cancelling ctx removes
// the temporary file and returns ctx.Err(), until the rename starts.
func RedactFile(ctx context.Context, path string) (int, error) {
	if err := reportOnly(path); err != nil {
		return 0, err
	}
	in, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	info, err := in.Stat()
	if err != nil {
		in.Close()
		return 0, err
	}
	r, err := newLogReader(in, 0)
	if err != nil {
		in.Close()
		return 0, err
	}
	if head, _ := r.Peek(8192); isBinary(head) {
		in.Close()
		return 0, nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".agentleak-*")
	if err != nil {
		in.Close()
		return 0, err
	}
	w := bufio.NewWriterSize(tmp, 1<<20)
	fail := func(err error) (int, error) {
		in.Close()
		tmp.Close()
		os.Remove(tmp.Name())
		return 0, err
	}
	out, err := r.writer(w)
	if err != nil {
		return fail(err)
	}
	n, err := redactRecords(ctx, r.Reader, out)
	if err != nil {
		return fail(err)
	}
	if n == 0 {
		return fail(nil)
	}
	if r.utf16 != nil && r.utf16.invalid {
		return fail(errInvalidUTF16)
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	in.Close()
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	os.Chmod(tmp.Name(), info.Mode().Perm())
	if err := keepOwner(tmp.Name(), info); err != nil {
		os.Remove(tmp.Name()) // the original is still untouched
		return 0, fmt.Errorf("keep owner of %s: %w", path, err)
	}
	os.Chtimes(tmp.Name(), time.Time{}, info.ModTime()) // agents clean up old sessions by age
	// The last chance to stop: a replace that has started is always finished.
	if err := ctx.Err(); err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	if err := replaceUnchanged(tmp.Name(), path, info); err != nil {
		os.Remove(tmp.Name())
		return 0, fmt.Errorf("replace %s: %w", path, err)
	}
	return n, nil
}

// redactRecords reads records from r and writes them redacted to w. It keeps
// one record ahead so a token split over two adjacent records becomes one
// replacement span. cursor is how many bytes of the pending record an earlier
// replacement across the previous boundary already covered.
func redactRecords(ctx context.Context, r *bufio.Reader, w io.Writer) (int, error) {
	var (
		pending    []byte
		own, ord   []Finding
		cursor     int
		hasPending bool
		n          int
	)
	// writeRecord writes one record with its findings replaced. skip is the
	// number of bytes of the next record already covered by a finding that
	// crossed the boundary.
	writeRecord := func(rec []byte, own, cross []Finding, cursor int) (int, error) {
		kept, skip := planRecord(rec, own, cross, cursor)
		pos := cursor
		for _, f := range kept {
			if f.Start > pos {
				if _, err := w.Write(rec[pos:f.Start]); err != nil {
					return 0, err
				}
			}
			if _, err := io.WriteString(w, "[REDACTED:"+f.Rule.ID+"]"); err != nil {
				return 0, err
			}
			n++
			pos = min(f.End, len(rec))
		}
		if pos < len(rec) {
			if _, err := w.Write(rec[pos:]); err != nil {
				return 0, err
			}
		}
		return skip, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		line, rerr := readRecord(r)
		lineOwn, lineOrd := recordFindings(line)
		if !hasPending {
			pending, own, ord, cursor, hasPending = line, lineOwn, lineOrd, 0, true
		} else {
			cross := boundaryFindings(pending, line, ord, lineOrd)
			skip, err := writeRecord(pending, own, cross, cursor)
			if err != nil {
				return 0, err
			}
			pending, own, ord, cursor = line, lineOwn, lineOrd, skip
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return 0, rerr
		}
	}
	if _, err := writeRecord(pending, own, nil, cursor); err != nil {
		return 0, err
	}
	return n, nil
}

// replaceUnchanged moves tmp over path, unless path was written since info was
// read: the new lines are not in tmp and would be lost.
func replaceUnchanged(tmp, path string, info os.FileInfo) error {
	now, err := os.Stat(path)
	if err != nil {
		return err
	}
	if now.Size() != info.Size() || !now.ModTime().Equal(info.ModTime()) {
		return errors.New("it changed while being redacted. Close the agent and run again")
	}
	return os.Rename(tmp, path)
}

// activeWindow: a file written this recently may belong to a running agent,
// which would keep appending to the old file handle.
const activeWindow = 2 * time.Minute

func recentlyWritten(path string, now time.Time) bool {
	info, err := os.Stat(path)
	return err == nil && now.Sub(info.ModTime()) < activeWindow
}
