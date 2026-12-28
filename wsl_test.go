package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

// utf16le encodes s the way wsl.exe prints it.
func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func TestParseDistros(t *testing.T) {
	ubuntu := []wslDistro{{"Ubuntu-24.04", true}, {"Debian", false}}
	const all = "Ubuntu-24.04\r\ndocker-desktop\r\ndocker-desktop-data\r\nDebian\r\n"
	tests := []struct {
		name         string
		all, running []byte
		want         []wslDistro
	}{
		{"UTF-16", utf16le(all), utf16le("Ubuntu-24.04\r\n"), ubuntu},
		{"UTF-16 with BOM", utf16le("\ufeff" + all), utf16le("\ufeffUbuntu-24.04\r\n"), ubuntu},
		{"UTF-8 (WSL_UTF8=1)", []byte(all), []byte("Ubuntu-24.04\r\n"), ubuntu},
		{"name outside ASCII", utf16le("Düsseldorf 開発\r\n"), nil, []wslDistro{{"Düsseldorf 開発", false}}},
		{"none running prints a message", utf16le("Debian\r\n"), utf16le("There are no running distributions.\r\n"), []wslDistro{{"Debian", false}}},
		{"similar names", utf16le("Ubuntu\r\nUbuntu-24.04\r\n"), utf16le("Ubuntu-24.04\r\n"), []wslDistro{{"Ubuntu", false}, {"Ubuntu-24.04", true}}},
		{"only Docker", utf16le("docker-desktop\r\n"), nil, nil},
		{"empty", nil, nil, nil},
		{"odd length", append(utf16le("Debian\r\n"), 'x'), nil, []wslDistro{{"Debian", false}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseDistros(tt.all, tt.running); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestWSLHomes(t *testing.T) {
	root := t.TempDir()
	if homes, denied, err := wslHomes(root); homes != nil || denied != nil || err != nil {
		t.Errorf("no homes: got %v, %v, %v", homes, denied, err)
	}
	if _, _, err := wslHomes(filepath.Join(root, "missing")); err == nil {
		t.Error("no error for a distribution that cannot be opened")
	}
	want := []string{filepath.Join(root, "root"), filepath.Join(root, "home", "ana"), filepath.Join(root, "home", "bob")}
	for _, dir := range want {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeLog(t, filepath.Join(root, "home", "notes.txt"), "not a home")
	if homes, denied, err := wslHomes(root); !reflect.DeepEqual(homes, want) || denied != nil || err != nil {
		t.Errorf("got %v, %v, %v, want %v", homes, denied, err, want)
	}
}

func TestExpandWSLPath(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	home := filepath.Join(t.TempDir(), "home", "ana")
	want := []string{filepath.Join(home, ".claude", "projects")}
	if got := expandWSLPath(home, "~/.claude/projects"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want only %q", got, want)
	}
	if got := expandWSLPath(home, "$APPDATA/Cursor/User/globalStorage/state.vscdb"); got != nil {
		t.Errorf("a Windows folder was used for a WSL home: %q", got)
	}
}

func TestSplitWSLPath(t *testing.T) {
	tests := []struct{ path, distro, rest, short string }{
		{`\\wsl.localhost\Ubuntu-24.04\home\ana\.claude\history.jsonl`, "Ubuntu-24.04", "/home/ana/.claude/history.jsonl", "Ubuntu-24.04:~/.claude/history.jsonl"},
		{`\\WSL.LOCALHOST\Debian\root\.codex\log`, "Debian", "/root/.codex/log", "Debian:/root/.codex/log"},
		{`\\wsl$\Debian\srv\log`, "Debian", "/srv/log", "Debian:/srv/log"},
		{"//wsl.localhost/Debian/home/ana", "Debian", "/home/ana", "Debian:~"},
		{`\\wsl.localhost\Debian`, "Debian", "/", "Debian:/"},
		{`\\wsl.localhost`, "", "", ""},
		{`\\server\wsl.localhost\Debian`, "", "", ""},
		{`C:\Users\ana\wsl.localhost\Debian`, "", "", ""},
		{"/home/ana/.claude", "", "", ""},
		{"", "", "", ""},
	}
	for _, tt := range tests {
		distro, rest := splitWSLPath(tt.path)
		if distro != tt.distro || rest != tt.rest {
			t.Errorf("splitWSLPath(%q) = %q, %q, want %q, %q", tt.path, distro, rest, tt.distro, tt.rest)
		}
		if distro == "" {
			continue
		}
		if got := shortPath(t.TempDir(), tt.path); got != tt.short {
			t.Errorf("shortPath(%q) = %q, want %q", tt.path, got, tt.short)
		}
		if _, err := RedactFile(tt.path); !errors.Is(err, errWSL) {
			t.Errorf("RedactFile(%q) = %v, want errWSL", tt.path, err)
		}
	}
}

// fakeWSL replaces the user's distributions with folders, and returns the
// home folder "ana" in each one.
func fakeWSL(t *testing.T, distros ...wslDistro) map[string]string {
	t.Helper()
	list, root, limit := listDistros, wslRoot, wslLimit
	t.Cleanup(func() { listDistros, wslRoot, wslLimit = list, root, limit })
	dir := t.TempDir()
	listDistros = func() []wslDistro { return distros }
	wslRoot = func(name string) string { return filepath.Join(dir, name) }
	homes := map[string]string{}
	for _, d := range distros {
		homes[d.Name] = filepath.Join(dir, d.Name, "home", "ana")
		if err := os.MkdirAll(homes[d.Name], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return homes
}

func reportText(home string, r *Report) string {
	var buf bytes.Buffer
	printReport(&buf, home, r, 0)
	return buf.String()
}

func TestScanWSL(t *testing.T) {
	homes := fakeWSL(t, wslDistro{"Up", true}, wslDistro{"Down", false})
	up := writeLog(t, filepath.Join(homes["Up"], ".claude", "projects", "p", "s.jsonl"), fakeToken())
	down := writeLog(t, filepath.Join(homes["Down"], ".codex", "history.jsonl"), fakeToken())
	home := t.TempDir()

	r := scanAll(home, nil, false)
	if len(r.Leaks) != 1 || !reflect.DeepEqual(r.Leaks[0].Files, []string{up}) || r.Scanned != 1 || r.Incomplete {
		t.Errorf("got %+v, want only the secret in the running distribution", r)
	}
	if out := reportText(home, r); !strings.Contains(out, "Down is stopped and was not scanned. Use --wsl") {
		t.Errorf("the stopped distribution is not named:\n%s", out)
	}

	r = scanAll(home, nil, true)
	if len(r.Leaks) != 1 || !reflect.DeepEqual(r.Leaks[0].Files, []string{up, down}) || r.Notes != nil {
		t.Errorf("with --wsl got %+v, want the secret in both", r)
	}

	// A file also given with --path is counted once.
	if r = scanAll(home, []string{up}, false); r.Scanned != 1 || r.Leaks[0].Count != 1 {
		t.Errorf("scanned %d files, want 1", r.Scanned)
	}
}

func TestScanWSLLimit(t *testing.T) {
	homes := fakeWSL(t, wslDistro{"Slow", true})
	writeLog(t, filepath.Join(homes["Slow"], ".claude", "history.jsonl"), "nothing here")
	wslLimit = 0
	home := t.TempDir()
	r := scanAll(home, nil, false)
	out := reportText(home, r)
	if !r.Incomplete || !strings.Contains(out, "Slow: the scan is incomplete") || strings.Contains(out, "No secrets found") {
		t.Errorf("incomplete = %v, report:\n%s", r.Incomplete, out)
	}
	if code := runScan(home, nil, false, true); code != 2 {
		t.Errorf("scan exit = %d, want 2", code)
	}
	if code := runFix(home, nil, false, true, true); code != 2 {
		t.Errorf("fix exit = %d, want 2", code)
	}
}

func TestScanWSLCannotOpen(t *testing.T) {
	fakeWSL(t, wslDistro{"Broken", true})
	wslRoot = func(string) string { return filepath.Join(t.TempDir(), "missing") }
	if r := scanAll(t.TempDir(), nil, false); !r.Incomplete || len(r.Notes) != 1 {
		t.Errorf("got %+v, want an incomplete scan", r)
	}
}

func TestScanWithoutWSL(t *testing.T) {
	fakeWSL(t)
	home := t.TempDir()
	r := scanAll(home, nil, true)
	if out := reportText(home, r); r.Incomplete || r.Notes != nil || !strings.Contains(out, "✓ No secrets found") || strings.Contains(out, "WSL") {
		t.Errorf("report changed without WSL:\n%s", out)
	}
}

func TestReportNamesDistribution(t *testing.T) {
	l := &Leak{Files: []string{
		filepath.Join(t.TempDir(), "s.jsonl"),
		`\\wsl.localhost\Debian\home\ana\.claude\history.jsonl`,
		`\\wsl.localhost\Debian\home\ana\.claude\second.jsonl`,
	}}
	out := reportText(t.TempDir(), &Report{Leaks: []*Leak{l}})
	if !strings.Contains(out, "Debian:~/.claude/history.jsonl") || strings.Contains(out, "second") || !strings.Contains(out, "inside the distribution") {
		t.Errorf("report:\n%s", out)
	}
}

// Windows reports a Linux link the way every system reports a dangling one.
func TestScanWSLReportsLinks(t *testing.T) {
	homes := fakeWSL(t, wslDistro{"Up", true})
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), filepath.Join(homes["Up"], ".claude")); err != nil {
		t.Skip("cannot create links:", err)
	}
	r := scanAll(t.TempDir(), nil, false)
	if !r.Incomplete || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], ".claude") {
		t.Errorf("incomplete = %v, notes = %q, want the link named once", r.Incomplete, r.Notes)
	}
}

func TestChatDBOptions(t *testing.T) {
	if got := chatDBOptions(`\\wsl.localhost\Debian\home\ana\.codex\thread_history_1.sqlite`); !strings.Contains(got, "immutable=1") {
		t.Errorf("WSL: %q would lock the file", got)
	}
	if got := chatDBOptions(filepath.Join(t.TempDir(), "state.vscdb")); strings.Contains(got, "immutable") {
		t.Errorf("local: %q would miss the newest chats", got)
	}
}

func TestPrintWSLSources(t *testing.T) {
	homes := fakeWSL(t, wslDistro{"Up", true}, wslDistro{"Down", false})
	log := writeLog(t, filepath.Join(homes["Up"], ".claude", "history.jsonl"), "x")
	var buf bytes.Buffer
	printWSLSources(&buf, false)
	for _, want := range []string{"WSL distribution Up\n", "found     " + log, "Down is stopped and was not checked"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output missing %q:\n%s", want, buf.String())
		}
	}
}
