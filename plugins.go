package main

import (
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Every detection rule and agent adapter is one YAML file, compiled into the
// binary. Adding a secret type or an agent is a one-file pull request.
//
//go:embed rules/*.yaml adapters/*.yaml
var pluginFS embed.FS

// RuleFile is the YAML form of a rule. See CONTRIBUTING.md.
type RuleFile struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description"`
	RotateURL   string   `yaml:"rotate_url"`
	Keywords    []string `yaml:"keywords"`
	// Token wraps the pattern so it only matches at a word boundary or right
	// after a JSON escape such as \n (where \b sees no boundary).
	Token       bool   `yaml:"token"`
	Pattern     string `yaml:"pattern"`
	SecretGroup int    `yaml:"secret_group"`
	// DotWithin is for short keywords that turn up by chance in base64: only
	// read around one when a '.' follows this closely. Needs token.
	DotWithin int `yaml:"dot_within"`
	Examples  struct {
		Match []struct {
			Text   string `yaml:"text"`
			Secret string `yaml:"secret"`
		} `yaml:"match"`
		Ignore []string `yaml:"ignore"`
	} `yaml:"examples"`
}

// Adapter says where one agent writes its session history.
type Adapter struct {
	ID       string   `yaml:"id"`
	Name     string   `yaml:"name"`
	Homepage string   `yaml:"homepage"`
	Paths    []string `yaml:"paths"`
	// Skip lists file names under those paths that hold the agent's own login.
	Skip []string `yaml:"skip"`
}

var severities = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

var idRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

var (
	rules    []Rule
	ruleDefs []RuleFile
	adapters []Adapter
)

func init() {
	var err error
	if ruleDefs, rules, err = loadRules(pluginFS, "rules"); err != nil {
		panic(err)
	}
	if adapters, err = loadAdapters(pluginFS, "adapters"); err != nil {
		panic(err)
	}
}

func yamlFiles(fsys fs.FS, dir string) ([]string, error) {
	names, err := fs.Glob(fsys, dir+"/*.yaml")
	sort.Strings(names)
	return names, err
}

func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	return dec.Decode(v)
}

func loadRules(fsys fs.FS, dir string) ([]RuleFile, []Rule, error) {
	names, err := yamlFiles(fsys, dir)
	if err != nil {
		return nil, nil, err
	}
	var defs []RuleFile
	var out []Rule
	seen := map[string]bool{}
	for _, n := range names {
		data, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, nil, err
		}
		var d RuleFile
		if err := decodeStrict(data, &d); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", n, err)
		}
		r, err := compileRule(d)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", n, err)
		}
		if d.ID+".yaml" != path.Base(n) {
			return nil, nil, fmt.Errorf("%s: file name must be %s.yaml", n, d.ID)
		}
		if seen[d.ID] {
			return nil, nil, fmt.Errorf("%s: duplicate id %q", n, d.ID)
		}
		seen[d.ID] = true
		defs = append(defs, d)
		out = append(out, r)
	}
	return defs, out, nil
}

func compileRule(d RuleFile) (Rule, error) {
	switch {
	case !idRe.MatchString(d.ID):
		return Rule{}, fmt.Errorf("id %q must be lower-case words joined by hyphens", d.ID)
	case d.Name == "":
		return Rule{}, fmt.Errorf("name is required")
	case len(d.Keywords) == 0:
		return Rule{}, fmt.Errorf("at least one keyword is required: it keeps scans fast")
	case slices.ContainsFunc(d.Keywords, func(k string) bool { return len(k) < 2 }):
		return Rule{}, fmt.Errorf("a keyword needs at least 2 characters")
	case d.DotWithin != 0 && !d.Token:
		return Rule{}, fmt.Errorf("dot_within needs token: true")
	case d.RotateURL != "" && !validRotateURL(d.RotateURL):
		return Rule{}, fmt.Errorf("rotate_url must be an absolute HTTPS URL without user info")
	case d.Pattern == "":
		return Rule{}, fmt.Errorf("pattern is required")
	case len(d.Examples.Match) == 0:
		return Rule{}, fmt.Errorf("at least one examples.match entry is required")
	}
	if _, ok := severities[d.Severity]; !ok {
		return Rule{}, fmt.Errorf("severity %q must be one of critical, high, medium, low", d.Severity)
	}
	pat, group := d.Pattern, d.SecretGroup
	if d.Token {
		pat = `(?:^|[^A-Za-z0-9_]|\\[nrt]|\\u[0-9a-fA-F]{4}|\[[0-9;]*[mK]|%[0-9A-Fa-f]{2})(` + pat + `)`
		group++
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return Rule{}, fmt.Errorf("pattern: %w", err)
	}
	if group > re.NumSubexp() {
		return Rule{}, fmt.Errorf("secret_group %d but the pattern has only %d group(s)", d.SecretGroup, re.NumSubexp())
	}
	return Rule{ID: d.ID, Name: d.Name, Severity: d.Severity, RotateURL: d.RotateURL, Keywords: d.Keywords, Re: re, Group: group, Token: d.Token, DotWithin: d.DotWithin}, nil
}

// Only bundled, reviewed rule metadata is used for these links. Never build
// destinations from a secret, a scanned log, or the dashboard's access token.
func validRotateURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.HasPrefix(raw, "https://") &&
		u.Hostname() != "" && u.User == nil && u.Port() == "" &&
		!strings.ContainsAny(raw, "\\ \t\r\n")
}

func loadAdapters(fsys fs.FS, dir string) ([]Adapter, error) {
	names, err := yamlFiles(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Adapter
	seen := map[string]bool{}
	for _, n := range names {
		data, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		var a Adapter
		if err := decodeStrict(data, &a); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		switch {
		case !idRe.MatchString(a.ID) || a.ID+".yaml" != path.Base(n):
			return nil, fmt.Errorf("%s: id must be lower-case-hyphenated and match the file name", n)
		case a.Name == "" || len(a.Paths) == 0:
			return nil, fmt.Errorf("%s: name and at least one path are required", n)
		case seen[a.ID]:
			return nil, fmt.Errorf("%s: duplicate id %q", n, a.ID)
		}
		for _, p := range a.Paths {
			if !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "$") {
				return nil, fmt.Errorf("%s: path %q must start with ~/ or an environment variable like $APPDATA", n, p)
			}
		}
		seen[a.ID] = true
		out = append(out, a)
	}
	return out, nil
}

// expandExample builds test strings. Example files must not contain
// anything that looks like a live credential, so they write the prefix split
// with ${} (an empty string) and long runs as ${rep:TEXT:N}.
var repRe = regexp.MustCompile(`\$\{rep:([^:}]*):(\d+)\}`)

func expandExample(s string) string {
	s = repRe.ReplaceAllStringFunc(s, func(m string) string {
		p := repRe.FindStringSubmatch(m)
		n, _ := strconv.Atoi(p[2])
		return strings.Repeat(p[1], n)
	})
	return strings.ReplaceAll(s, "${}", "")
}
