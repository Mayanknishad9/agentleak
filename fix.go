package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// RedactFile rewrites a file with every secret replaced, and returns how
// many it replaced. It writes a temporary file next to the original and
// renames it over the original only after a complete, flushed write, so an
// interrupted run never leaves a half-written transcript.
func RedactFile(path string) (int, error) {
	in, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	info, err := in.Stat()
	if err != nil {
		in.Close()
		return 0, err
	}
	r := bufio.NewReaderSize(in, 1<<20)
	if head, _ := r.Peek(8192); isBinary(head) {
		in.Close()
		if isChatDB(path) {
			return 0, errDatabase
		}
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
	for {
		line, rerr := r.ReadBytes('\n')
		fs := FindLine(line)
		n += len(fs)
		if _, err := w.Write(Redact(line, fs)); err != nil {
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return 0, fmt.Errorf("replace %s: %w", path, err)
	}
	return n, nil
}

// activeWindow: a file written this recently may belong to a running agent,
// which would keep appending to the old file handle.
const activeWindow = 2 * time.Minute

func recentlyWritten(path string, now time.Time) bool {
	info, err := os.Stat(path)
	return err == nil && now.Sub(info.ModTime()) < activeWindow
}
