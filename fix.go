package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errSnapshot is returned by RedactFile for a Claude Code file snapshot.
var errSnapshot = errors.New("/rewind restores your files from it, so a redacted copy would overwrite the real file. Delete it if you don't need to rewind that session")

// errWSL is returned by RedactFile for a file in WSL.
var errWSL = errors.New("replacing it from Windows would change its Linux owner and permissions. Run agentleak inside WSL to redact it")

// reportOnly returns why a file is scanned but never rewritten, or nil.
func reportOnly(path string) error {
	if isChatDB(path) {
		return errDatabase
	}
	if strings.Contains(filepath.ToSlash(path), "/file-history/") {
		return errSnapshot
	}
	if distro, _ := splitWSLPath(path); distro != "" {
		return errWSL
	}
	return nil
}

// RedactFile rewrites a file with every secret replaced, and returns how
// many it replaced. It writes a temporary file next to the original and
// renames it over the original only after a complete, flushed write, so an
// interrupted run never leaves a half-written transcript.
func RedactFile(path string) (int, error) {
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
	n := 0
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
	for {
		line, rerr := readRecord(r.Reader)
		fs := FindLine(line)
		n += len(fs)
		if _, err := out.Write(Redact(line, fs)); err != nil {
			return fail(err)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return fail(rerr)
		}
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
	os.Chtimes(tmp.Name(), time.Time{}, info.ModTime()) // agents clean up old sessions by age
	if err := replaceUnchanged(tmp.Name(), path, info); err != nil {
		os.Remove(tmp.Name())
		return 0, fmt.Errorf("replace %s: %w", path, err)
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
