package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKiloCodeSources(t *testing.T) {
	home := t.TempDir()
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	root := filepath.Join(data, "kilo")
	log := writeLog(t, filepath.Join(root, "log", "opencode.log"), "stub")
	writeLog(t, filepath.Join(root, "log", "auth.json"), "stub")
	writeLog(t, filepath.Join(root, "log", "mcp-auth.json"), "stub")
	writeLog(t, filepath.Join(root, "kilo.db-wal"), "stub")
	writeLog(t, filepath.Join(root, "other.db"), "stub")

	var found []string
	for _, f := range Discover(home, nil) {
		if f.Agent == "Kilo Code" {
			found = append(found, f.Path)
		}
	}
	if len(found) != 1 || found[0] != log {
		t.Fatalf("Kilo Code files = %v, want only %s", found, log)
	}
}

func TestSources(t *testing.T) {
	home := t.TempDir()
	present := filepath.Join(home, ".claude", "projects")
	if err := os.MkdirAll(present, 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(home, ".gemini", "tmp")

	moved := t.TempDir()
	movedProjects := filepath.Join(moved, "projects")
	if err := os.MkdirAll(movedProjects, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", moved)

	got := Sources(home)
	find := func(agent, path string) (Source, bool) {
		for _, s := range got {
			if s.Agent == agent && s.Path == path {
				return s, true
			}
		}
		return Source{}, false
	}

	if s, ok := find("Claude Code", present); !ok || !s.Found {
		t.Errorf("default Claude Code projects = %+v, ok=%v; want found", s, ok)
	}
	if s, ok := find("Claude Code", movedProjects); !ok || !s.Found {
		t.Errorf("moved Claude Code projects = %+v, ok=%v; want found", s, ok)
	}
	if s, ok := find("Gemini CLI", missing); !ok || s.Found {
		t.Errorf("missing Gemini CLI tmp = %+v, ok=%v; want not found", s, ok)
	}

	var buf bytes.Buffer
	printSources(&buf, home)
	out := buf.String()
	for _, want := range []string{
		"found     " + present,
		"found     " + movedProjects,
		"not found " + missing,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestSourcesDeduplicatesDefaultMovedDir(t *testing.T) {
	home := t.TempDir()
	defaultClaude := filepath.Join(home, ".claude")
	projects := filepath.Join(defaultClaude, "projects")
	if err := os.MkdirAll(projects, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", defaultClaude)

	count := 0
	for _, s := range Sources(home) {
		if s.Agent == "Claude Code" && s.Path == projects {
			count++
		}
	}
	if count != 1 {
		t.Errorf("got %d entries for %s, want 1", count, projects)
	}
}

func TestSourcesGrokHome(t *testing.T) {
	home := t.TempDir()
	grokHome := t.TempDir()
	t.Setenv("GROK_HOME", grokHome)

	sessions := filepath.Join(grokHome, "sessions")
	if err := os.MkdirAll(sessions, 0o755); err != nil {
		t.Fatal(err)
	}

	got := Sources(home)
	var sawDefault, sawMoved bool
	for _, s := range got {
		if s.Agent != "Grok CLI" {
			continue
		}
		if s.Path == filepath.Join(home, ".grok", "sessions") && !s.Found {
			sawDefault = true
		}
		if s.Path == sessions && s.Found {
			sawMoved = true
		}
	}
	if !sawDefault || !sawMoved {
		t.Errorf("saw default=%v, moved=%v; want both", sawDefault, sawMoved)
	}
}

func TestSourcesGlobAndCodexHome(t *testing.T) {
	home := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)

	db := filepath.Join(codexHome, "thread_history_1.sqlite")
	writeLog(t, db, "stub")

	got := Sources(home)
	var sawDefaultGlob, sawMatchedDB bool
	wantDefaultGlob := filepath.Join(home, ".codex", "thread_history_*.sqlite")
	for _, s := range got {
		if s.Agent == "Codex" && s.Path == wantDefaultGlob && !s.Found {
			sawDefaultGlob = true
		}
		if s.Agent == "Codex" && s.Path == db && s.Found {
			sawMatchedDB = true
		}
	}
	if !sawDefaultGlob {
		t.Errorf("missing unmatched default glob entry %s", wantDefaultGlob)
	}
	if !sawMatchedDB {
		t.Errorf("missing matched CODEX_HOME db entry %s", db)
	}
}

func TestSourcesFollowsCopilotHome(t *testing.T) {
	home := t.TempDir()
	copilotHome := t.TempDir()
	t.Setenv("COPILOT_HOME", copilotHome)

	logFile := writeLog(t, filepath.Join(copilotHome, "session-state", "session.jsonl"), "stub")
	writeLog(t, filepath.Join(copilotHome, "logs", "auth.json"), "stub")

	var sawLog, sawLogin bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "Copilot CLI" && f.Path == logFile {
			sawLog = true
		}
		if strings.HasSuffix(f.Path, string(filepath.Separator)+"auth.json") {
			sawLogin = true
		}
	}
	if !sawLog {
		t.Errorf("missing COPILOT_HOME log %s", logFile)
	}
	if sawLogin {
		t.Errorf("login file in COPILOT_HOME was not skipped")
	}
}

func TestSourcesFollowsXDGDataHome(t *testing.T) {
	home := t.TempDir()
	dataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataHome)

	// XDG_DATA_HOME replaces ~/.local/share, so opencode's folder must survive.
	store := writeLog(t, filepath.Join(dataHome, "opencode", "storage", "part.json"), "stub")

	var sawStore bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "opencode" && f.Path == store {
			sawStore = true
		}
	}
	if !sawStore {
		t.Errorf("missing XDG_DATA_HOME log %s", store)
	}
}

func TestSourcesFollowsXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)

	gooseHistory := writeLog(t, filepath.Join(configHome, "goose", "history.txt"), "stub")
	cursorDB := writeLog(t, filepath.Join(configHome, "Cursor", "User", "globalStorage", "state.vscdb"), "stub")

	var sawGoose, sawCursor bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "Goose" && f.Path == gooseHistory {
			sawGoose = true
		}
		if f.Agent == "Cursor" && f.Path == cursorDB {
			sawCursor = true
		}
	}
	if !sawGoose {
		t.Errorf("missing XDG_CONFIG_HOME Goose log %s", gooseHistory)
	}
	if !sawCursor {
		t.Errorf("missing XDG_CONFIG_HOME Cursor db %s", cursorDB)
	}
}

func TestSourcesFollowsXDGStateHome(t *testing.T) {
	home := t.TempDir()
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)

	gooseLog := writeLog(t, filepath.Join(stateHome, "goose", "logs", "server.log"), "stub")

	var sawGoose bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "Goose" && f.Path == gooseLog {
			sawGoose = true
		}
	}
	if !sawGoose {
		t.Errorf("missing XDG_STATE_HOME Goose log %s", gooseLog)
	}
}

func TestSourcesFollowsContinueGlobalDir(t *testing.T) {
	home := t.TempDir()
	continueDir := t.TempDir()
	t.Setenv("CONTINUE_GLOBAL_DIR", continueDir)

	session := writeLog(t, filepath.Join(continueDir, "sessions", "session.json"), "stub")
	writeLog(t, filepath.Join(continueDir, "auth.json"), "stub")

	var sawSession, sawLogin bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "Continue" && f.Path == session {
			sawSession = true
		}
		if strings.HasSuffix(f.Path, string(filepath.Separator)+"auth.json") {
			sawLogin = true
		}
	}
	if !sawSession {
		t.Errorf("missing CONTINUE_GLOBAL_DIR session %s", session)
	}
	if sawLogin {
		t.Errorf("login file in CONTINUE_GLOBAL_DIR was not skipped")
	}
}

func TestSourcesFollowsGeminiCLIHome(t *testing.T) {
	home := t.TempDir()
	geminiHome := t.TempDir()
	t.Setenv("GEMINI_CLI_HOME", geminiHome)

	logFile := writeLog(t, filepath.Join(geminiHome, ".gemini", "tmp", "session.json"), "stub")
	writeLog(t, filepath.Join(geminiHome, ".gemini", "oauth_creds.json"), "stub")

	var sawLog, sawCreds bool
	for _, f := range Discover(home, nil) {
		if f.Agent == "Gemini CLI" && f.Path == logFile {
			sawLog = true
		}
		if strings.HasSuffix(f.Path, "oauth_creds.json") {
			sawCreds = true
		}
	}
	if !sawLog {
		t.Errorf("missing GEMINI_CLI_HOME log %s", logFile)
	}
	if sawCreds {
		t.Errorf("oauth_creds.json in GEMINI_CLI_HOME was not skipped")
	}
}

func TestSourcesClineVSCodeTasks(t *testing.T) {
	home := t.TempDir()
	appData := t.TempDir()
	t.Setenv("APPDATA", appData)

	clineLog := writeLog(t, filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "tasks", "t1", "ui_messages.json"), "stub")
	rooLog := writeLog(t, filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "tasks", "t2", "ui_messages.json"), "stub")
	clineSession := writeLog(t, filepath.Join(home, ".cline", "data", "sessions", "s1", "s1.messages.json"), "stub")
	writeLog(t, filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "tasks", "secrets.json"), "stub")

	var sawCline, sawRoo, sawSession, sawSecrets bool
	for _, f := range Discover(home, nil) {
		switch f.Path {
		case clineLog:
			sawCline = true
		case rooLog:
			sawRoo = true
		case clineSession:
			sawSession = true
		}
		if strings.HasSuffix(f.Path, string(filepath.Separator)+"secrets.json") {
			sawSecrets = true
		}
	}
	if !sawCline || !sawRoo || !sawSession {
		t.Errorf("saw Cline=%v, Roo=%v, session=%v; want all task logs", sawCline, sawRoo, sawSession)
	}
	if sawSecrets {
		t.Errorf("secrets.json in VS Code tasks was not skipped")
	}
}
