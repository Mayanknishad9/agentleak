package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"sync"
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
	ignoreFile        string

	mu    sync.Mutex
	last  *scanResult
	byKey map[string]*Leak // full file paths, never sent to the browser
}

type scanResult struct {
	Leaks       []*Leak        `json:"leaks"`
	Ignored     int            `json:"ignored"`
	IgnoredList []ignoredEntry `json:"ignored_list"`
	Scanned     int            `json:"scanned"`
	Bytes       int64          `json:"bytes"`
	Agents      string         `json:"agents"`
	TookMS      int64          `json:"took_ms"`
	Finished    time.Time      `json:"finished"`
	Rules       int            `json:"rules"`
}

func runServe(home string, extra []string, addr string, open bool) int {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		fatal(err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		fatal(fmt.Errorf("--addr %s: the dashboard only listens on a loopback address such as 127.0.0.1", addr))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatal(err)
	}
	s := newServer(home, extra, ln.Addr().String())
	url := fmt.Sprintf("http://%s/#%s", s.host, s.token)
	fmt.Printf("agentleak dashboard: %s\nOnly this machine can reach it. Press Ctrl+C to stop.\n", url)
	if open {
		openBrowser(url)
	}
	if err := http.Serve(ln, s.routes()); err != nil {
		fatal(err)
	}
	return 0
}

func newServer(home string, extra []string, host string) *server {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		fatal(err)
	}
	p, err := ignorePath()
	if err != nil {
		fatal(err)
	}
	return &server{home: home, extra: extra, ignoreFile: p, host: host, token: hex.EncodeToString(b)}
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
	mux.HandleFunc("POST /api/ignore", s.guard(s.handleIgnore))
	mux.HandleFunc("POST /api/unignore", s.guard(s.handleUnignore))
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
	entries, _ := loadIgnored(s.ignoreFile)
	if entries == nil {
		entries = []ignoredEntry{}
	}
	files := Discover(s.home, s.extra)
	leaks, hidden, scanned, size := ScanFiltered(files, ignoredSet(entries))
	byKey := map[string]*Leak{}
	view := make([]*Leak, 0, len(leaks))
	for _, l := range leaks {
		byKey[l.Fingerprint] = l
		c := *l
		c.Files = make([]string, len(l.Files))
		for i, f := range l.Files {
			c.Files[i] = shortPath(s.home, f)
		}
		view = append(view, &c)
	}
	s.byKey = byKey
	s.last = &scanResult{Leaks: view, Ignored: hidden, IgnoredList: entries, Scanned: scanned, Bytes: size, Agents: agentsOf(files),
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
	entries, err := loadIgnored(s.ignoreFile)
	if err != nil {
		http.Error(w, "can't read ignore list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	ignored := ignoredSet(entries)
	now := time.Now()
	for f := range files {
		if !req.Force && recentlyWritten(f, now) {
			out.Skipped = append(out.Skipped, shortPath(s.home, f))
			continue
		}
		n, err := RedactFileExcept(f, ignored)
		if err != nil {
			out.Failed = append(out.Failed, shortPath(s.home, f)+": "+err.Error())
			continue
		}
		out.Redacted += n
	}
	out.Scan = s.scan()
	writeJSON(w, http.StatusOK, out)
}

func (s *server) handleIgnore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
		Reason      string `json:"reason"`
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, `send {"fingerprint": "..."}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := addIgnored(s.ignoreFile, req.Fingerprint, req.Reason, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, s.scan())
}

func (s *server) handleUnignore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, `send {"fingerprint": "..."}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := removeIgnored(s.ignoreFile, req.Fingerprint); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, s.scan())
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
