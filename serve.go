//go:build !js

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

// server serves the dashboard on loopback only. Every API call must carry
// the random token printed at start, and the Host header must be the
// loopback address, so other websites open in the browser (CSRF, DNS
// rebinding) cannot read findings or trigger a redaction.
type server struct {
	home, token, host string
	extra             []string
	wsl               bool // also scan stopped WSL distributions

	mu    sync.Mutex
	last  *scanResult
	byKey map[string]*Leak // full file paths, never sent to the browser

	ctx       context.Context // cancelled by Ctrl+C
	redacting sync.Mutex      // held while files are rewritten
	stopped   bool            // Ctrl+C cut a redaction short; guarded by redacting
}

type scanResult struct {
	Leaks    []*Leak   `json:"leaks"`
	Scanned  int       `json:"scanned"`
	Unread   int       `json:"unread"`
	Notes    []string  `json:"notes"`
	Bytes    int64     `json:"bytes"`
	Agents   string    `json:"agents"`
	TookMS   int64     `json:"took_ms"`
	Finished time.Time `json:"finished"`
	Rules    int       `json:"rules"`
}

func runServe(home string, extra []string, wsl bool, addr string, open bool) int {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		fatal(err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		fatal(fmt.Errorf("--addr %s: the dashboard only listens on a loopback address such as 127.0.0.1", addr))
	}
	ln, err := listen(addr)
	if err != nil {
		fatal(err)
	}
	s := newServer(home, extra, ln.Addr().String())
	s.wsl = wsl
	ctx, stop := stopContext()
	defer stop()
	s.ctx = ctx
	url := fmt.Sprintf("http://%s/#%s", s.host, s.token)
	fmt.Printf("agentleak dashboard: %s\nOnly this machine can reach it. Press Ctrl+C to stop.\n", url)
	if open {
		openBrowser(url)
	}
	code, err := s.serve(ln)
	if err != nil {
		fatal(err)
	}
	return code
}

// serve answers requests until Ctrl+C and returns the exit status. It waits for
// a running redaction to clean up, but not for a scan, which changes nothing.
func (s *server) serve(ln net.Listener) (int, error) {
	errc := make(chan error, 1)
	go func() { errc <- http.Serve(ln, s.routes()) }()
	select {
	case err := <-errc:
		return 0, err
	case <-s.ctx.Done():
	}
	s.redacting.Lock() // never released, so no other redaction can start
	ln.Close()
	if s.stopped {
		return 1, nil // secrets are still on disk
	}
	return 0, nil
}

// wsaeaddrinuse is the Windows error for a taken port. On Windows,
// syscall.EADDRINUSE is a made-up number that the system never returns.
const wsaeaddrinuse = syscall.Errno(10048)

func listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	inUse := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		inUse = wsaeaddrinuse
	}
	if !errors.Is(err, inUse) {
		return ln, err
	}
	host, port, _ := net.SplitHostPort(addr)
	free := "7778"
	if port == free {
		free = "7779"
	}
	return nil, fmt.Errorf("%s is already in use. Another agentleak serve may still be running: use its dashboard or stop it.\nTo use another port: agentleak serve --addr %s", addr, net.JoinHostPort(host, free))
}

func newServer(home string, extra []string, host string) *server {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		fatal(err)
	}
	return &server{ctx: context.Background(), home: home, extra: extra, host: host, token: hex.EncodeToString(b)}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:")
		w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/scan", s.guard(s.handleScan))
	mux.HandleFunc("POST /api/fix", s.guard(s.handleFix))
	return s.checkHost(mux)
}

func (s *server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(s.host)
		if r.Host != s.host && r.Host != "localhost:"+port {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *server) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Agentleak-Token")), []byte(s.token)) != 1 {
			http.Error(w, "missing or wrong token: open the URL agentleak printed", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (s *server) scan() *scanResult {
	start := time.Now()
	r := scanAll(s.home, s.extra, s.wsl)
	notes := append([]string{}, r.Notes...)
	for _, e := range r.ReadErrs[:min(len(r.ReadErrs), 5)] { // the total is in Unread
		notes = append(notes, "Could not read "+shortPath(s.home, e.Path)+": "+e.reason())
	}
	byKey := map[string]*Leak{}
	view := make([]*Leak, 0, len(r.Leaks))
	for _, l := range r.Leaks {
		byKey[l.Fingerprint] = l
		c := *l
		c.Files = make([]string, len(l.Files))
		for i, f := range l.Files {
			c.Files[i] = shortPath(s.home, f)
		}
		view = append(view, &c)
	}
	s.byKey = byKey
	s.last = &scanResult{Leaks: view, Scanned: r.Scanned, Unread: len(r.ReadErrs), Notes: notes,
		Bytes: r.Size, Agents: agentsOf(r.Files),
		TookMS: time.Since(start).Milliseconds(), Finished: time.Now(), Rules: len(rules)}
	return s.last
}

func (s *server) handleScan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := s.last
	if res == nil || r.URL.Query().Get("refresh") == "1" {
		res = s.scan()
	}
	writeJSON(w, http.StatusOK, res)
}

// handleFix redacts every secret in the files where the chosen leaks were
// found, then rescans. It honours the same in-use guard as "agentleak fix".
func (s *server) handleFix(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprints []string `json:"fingerprints"`
		Force        bool     `json:"force"`
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil || len(req.Fingerprints) == 0 {
		http.Error(w, "send {\"fingerprints\": [...]}", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byKey == nil {
		s.scan()
	}
	files := map[string]bool{}
	for _, fp := range req.Fingerprints {
		l := s.byKey[fp]
		if l == nil {
			http.Error(w, "unknown fingerprint "+fp+": rescan and try again", http.StatusConflict)
			return
		}
		for _, f := range l.Files {
			files[f] = true
		}
	}
	out := struct {
		Redacted int      `json:"redacted"`
		Skipped  []string `json:"skipped"`
		Failed   []string `json:"failed"`
		Scan     any      `json:"scan"`
	}{Skipped: []string{}, Failed: []string{}}
	now := time.Now()
	done := 0
	s.redacting.Lock()
	unlock := sync.OnceFunc(s.redacting.Unlock)
	defer unlock() // even after a panic, or Ctrl+C would wait forever
	for _, f := range slices.Sorted(maps.Keys(files)) {
		if s.stopped = s.ctx.Err() != nil; s.stopped {
			break
		}
		if !req.Force && reportOnly(f) == nil && recentlyWritten(f, now) {
			out.Skipped = append(out.Skipped, shortPath(s.home, f))
			continue
		}
		n, err := RedactFile(s.ctx, f)
		if s.stopped = errors.Is(err, context.Canceled); s.stopped {
			break
		}
		if err != nil {
			out.Failed = append(out.Failed, shortPath(s.home, f)+": "+err.Error())
			continue
		}
		out.Redacted += n
		done++
	}
	stopped := s.stopped
	if stopped {
		fmt.Fprintln(os.Stderr, stoppedMessage(done, len(files)))
	}
	unlock()
	if stopped {
		http.Error(w, stoppedMessage(done, len(files)), http.StatusServiceUnavailable)
		return
	}
	out.Scan = s.scan()
	writeJSON(w, http.StatusOK, out)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start() // best effort: the URL is printed anyway
}
