package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cancelWhen is a context that is cancelled as soon as cond is true, so a test
// can stop a redaction at an exact point.
type cancelWhen struct {
	context.Context
	cond func() bool
}

func (c cancelWhen) Err() error {
	if c.cond() {
		return context.Canceled
	}
	return c.Context.Err()
}

func tempFiles(t *testing.T, dir string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, ".agentleak-*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func checkUntouched(t *testing.T, path, want string) {
	t.Helper()
	if got, _ := os.ReadFile(path); string(got) != want {
		t.Errorf("%s changed", path)
	}
	if left := tempFiles(t, filepath.Dir(path)); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestRedactFileCancelled(t *testing.T) {
	body := strings.Repeat("TOKEN="+fakeToken()+"\n", 100)
	hasTemp := func(t *testing.T, dir string, size int64) bool {
		for _, f := range tempFiles(t, dir) {
			if info, err := os.Stat(f); err == nil && info.Size() >= size {
				return true
			}
		}
		return false
	}
	for _, tt := range []struct {
		name string
		size int64 // of the temporary file when the cancel comes
	}{
		{"while writing", 0},
		{"just before the replace", 1}, // the small log is only flushed at the end
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := writeLog(t, filepath.Join(t.TempDir(), "log"), body)
			reached := false
			ctx := cancelWhen{t.Context(), func() bool {
				reached = reached || hasTemp(t, filepath.Dir(p), tt.size)
				return reached
			}}
			if n, err := RedactFile(ctx, p); n != 0 || !errors.Is(err, context.Canceled) {
				t.Errorf("RedactFile = %d, %v; want 0, context.Canceled", n, err)
			}
			if !reached {
				t.Error("the redaction was never cancelled midway")
			}
			checkUntouched(t, p, body)
		})
	}
}

func TestFixStopped(t *testing.T) {
	old := stopContext
	t.Cleanup(func() { stopContext = old })
	for _, asJSON := range []bool{false, true} {
		home := t.TempDir()
		body := "TOKEN=" + fakeToken() + "\n"
		a := writeLog(t, filepath.Join(home, "logs", "a.log"), body)
		b := writeLog(t, filepath.Join(home, "logs", "b.log"), body)
		// Ctrl+C comes while b.log is being written.
		stopContext = func() (context.Context, context.CancelFunc) {
			return cancelWhen{t.Context(), func() bool {
				got, _ := os.ReadFile(a)
				return !strings.Contains(string(got), fakeToken()) && len(tempFiles(t, filepath.Dir(b))) > 0
			}}, func() {}
		}
		var out, errOut bytes.Buffer
		code := runFixTo(home, []string{filepath.Dir(a)}, false, true, true, asJSON, strings.NewReader(""), &out, &errOut)
		if code != 1 {
			t.Errorf("fix exit = %d, want 1", code)
		}
		if !strings.Contains(errOut.String(), "finished 1 of 2 file(s)") {
			t.Errorf("stderr = %q, want the number of finished files", errOut.String())
		}
		if got, _ := os.ReadFile(a); string(got) != "TOKEN=[REDACTED:github-token]\n" {
			t.Errorf("a.log = %q, want it redacted", got)
		}
		checkUntouched(t, b, body)
		if asJSON {
			var got fixResult
			decodeJSON(t, out.String(), &got)
			if got.Redacted != 1 || len(got.Skipped) != 1 || got.Skipped[0].Path != "~/logs/b.log" {
				t.Errorf("JSON = %+v, want 1 redacted and b.log skipped", got)
			}
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// Catching Ctrl+C before the question is answered would make it do nothing there.
func TestFixCatchesCtrlCOnlyAfterTheQuestion(t *testing.T) {
	old := stopContext
	t.Cleanup(func() { stopContext = old })
	caught := false
	stopContext = func() (context.Context, context.CancelFunc) {
		caught = true
		return t.Context(), func() {}
	}
	home := t.TempDir()
	p := writeLog(t, filepath.Join(home, "log"), fakeToken())
	answer := strings.NewReader("y\n")
	stdin := readerFunc(func(b []byte) (int, error) {
		if caught {
			t.Error("Ctrl+C is already caught at the question")
		}
		return answer.Read(b)
	})
	var out, errOut bytes.Buffer
	if code := runFixTo(home, []string{p}, false, false, true, false, stdin, &out, &errOut); code != 0 {
		t.Fatalf("fix exit = %d: %s", code, errOut.String())
	}
	if !caught {
		t.Error("Ctrl+C was not caught while redacting")
	}
}

func TestServeWaitsForRedaction(t *testing.T) {
	home := t.TempDir()
	body := "TOKEN=" + fakeToken() + "\n"
	p := writeLog(t, filepath.Join(home, "logs", "a.log"), body)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(home, []string{p}, ln.Addr().String())
	fp := s.scan().Leaks[0].Fingerprint

	ctrlC, cancel := context.WithCancel(t.Context())
	started, release := make(chan struct{}), make(chan struct{})
	first := true
	s.ctx = cancelWhen{ctrlC, func() bool { // hold the redaction midway
		if first && len(tempFiles(t, filepath.Dir(p))) > 0 {
			first = false
			close(started)
			<-release
		}
		return false
	}}
	exit := make(chan int, 1)
	go func() {
		code, _ := s.serve(ln)
		exit <- code
	}()
	go func() {
		r, _ := http.NewRequest("POST", "http://"+s.host+"/api/fix", strings.NewReader(`{"force":true,"fingerprints":["`+fp+`"]}`))
		r.Header.Set("X-Agentleak-Token", s.token)
		r.Header.Set("Content-Type", "application/json")
		if res, err := http.DefaultClient.Do(r); err == nil {
			res.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the redaction did not start")
	}
	cancel()
	select {
	case <-exit:
		t.Error("serve exited during a redaction")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case code := <-exit:
		if code != 1 {
			t.Errorf("serve exit = %d, want 1", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit after the redaction stopped")
	}
	checkUntouched(t, p, body)
}

// A large log must stop at the next record, not after the whole file.
func TestRedactRecordsStopsMidway(t *testing.T) {
	var out bytes.Buffer
	ctx := cancelWhen{t.Context(), func() bool { return out.Len() > 0 }}
	in := bufio.NewReader(strings.NewReader(strings.Repeat("line\n", 100)))
	if _, err := redactRecords(ctx, in, &out); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if out.String() != "line\n" {
		t.Errorf("wrote %d bytes after the cancel", out.Len()-len("line\n"))
	}
}
