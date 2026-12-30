// The browser version. site/worker.js loads it and serves the files the user
// picked through a read-only file system, so the scanner is the same code.
package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall/js"
)

func main() {
	js.Global().Set("agentleakInfo", js.FuncOf(func(js.Value, []js.Value) any { return browserInfo() }))
	js.Global().Set("agentleakScan", js.FuncOf(func(_ js.Value, args []js.Value) any {
		names, done := args[0].String(), args[1]
		go func() { done.Invoke(browserScan(names)) }() // file reads would deadlock in the callback itself
		return nil
	}))
	select {}
}

// browserInfo describes the rules and where each agent keeps its logs.
func browserInfo() string {
	type agent struct {
		Name  string   `json:"name"`
		Paths []string `json:"paths"`
	}
	agents := []agent{}
	for _, a := range adapters {
		agents = append(agents, agent{a.Name, a.Paths})
	}
	out, _ := json.Marshal(map[string]any{"rules": len(rules), "agents": agents})
	return string(out)
}

// browserScan scans a JSON list of files and returns the report as JSON.
func browserScan(list string) string {
	var in []File
	if err := json.Unmarshal([]byte(list), &in); err != nil {
		return `{"error":"bad file list"}`
	}
	var files []File
	logins := 0
	for _, f := range in {
		if isLogin(f.Path) {
			logins++
			continue
		}
		f.Agent = agentFor(f.Path)
		files = append(files, f)
	}
	leaks, scanned, size, readErrs := ScanWithErrors(files)
	type unread struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	missed := []unread{}
	for _, e := range readErrs {
		err := e.Err
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		missed = append(missed, unread{e.Path, err.Error()})
	}
	if leaks == nil {
		leaks = []*Leak{}
	}
	out, _ := json.Marshal(map[string]any{
		"leaks": leaks, "scanned": scanned, "bytes": size, "unread": missed, "logins": logins,
	})
	return string(out)
}

// isLogin reports whether a file holds an agent's own login.
func isLogin(p string) bool {
	name := path.Base(p)
	if skipNames[strings.ToLower(name)] {
		return true
	}
	for _, a := range adapters {
		if contains(a.Skip, name) {
			return true
		}
	}
	return false
}

// agentFor names the agent whose folder (such as .claude) is in the path.
func agentFor(p string) string {
	for _, a := range adapters {
		for _, raw := range a.Paths {
			dir, ok := strings.CutPrefix(path.Dir(raw), "~/")
			if ok && strings.Contains(p, "/"+dir+"/") {
				return a.Name
			}
		}
	}
	return "Your files"
}
