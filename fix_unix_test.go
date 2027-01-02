//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func ownerOf(t *testing.T, path string) (uint32, uint32) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no owner in FileInfo")
	}
	return st.Uid, st.Gid
}

// A redacted log must belong to whoever owned it before, or an agent that runs
// as its own user can no longer write to its own log after `sudo agentleak fix`.
func TestRedactKeepsTheOwner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")
	if err := os.WriteFile(path, []byte(`{"text":"`+fakeGitHub+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantUid, wantGid := ownerOf(t, path)
	if _, err := RedactFile(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	gotUid, gotGid := ownerOf(t, path)
	if gotUid != wantUid || gotGid != wantGid {
		t.Errorf("owner is %d:%d, want %d:%d", gotUid, gotGid, wantUid, wantGid)
	}
}

// When the owner cannot be copied, the original is left exactly as it was and
// no temporary file is left beside it.
func TestRedactLeavesTheOriginalWhenTheOwnerCannotBeKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")
	original := []byte(`{"text":"` + fakeGitHub + `"}` + "\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	saved := chownFile
	chownFile = func(string, int, int) error { return errors.New("operation not permitted") }
	t.Cleanup(func() { chownFile = saved })

	if _, err := RedactFile(t.Context(), path); err == nil {
		t.Fatal("want an error when the owner cannot be kept")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Error("the original file was changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("%d files left in the folder, want only the original", len(entries))
	}
}
