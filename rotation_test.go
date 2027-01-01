package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledRotateURLs(t *testing.T) {
	// Exact official hosts are reviewed independently of the YAML metadata.
	hosts := map[string]string{
		"airtable-personal-access-token": "support.airtable.com",
		"anthropic-key":                  "platform.claude.com",
		"aws-access-key":                 "docs.aws.amazon.com",
		"aws-secret-key":                 "docs.aws.amazon.com",
		"azure-storage-key":              "learn.microsoft.com",
		"digitalocean-token":             "docs.digitalocean.com",
		"discord-bot-token":              "support-dev.discord.com",
		"docker-hub-token":               "docs.docker.com",
		"github-pat":                     "docs.github.com",
		"github-token":                   "docs.github.com",
		"gitlab-token":                   "docs.gitlab.com",
		"google-api-key":                 "docs.cloud.google.com",
		"google-oauth-secret":            "developers.google.com",
		"groq-key":                       "console.groq.com",
		"huggingface-token":              "huggingface.co",
		"linear-api-key":                 "linear.app",
		"notion-token":                   "www.notion.com",
		"npm-token":                      "docs.npmjs.com",
		"openai-key":                     "platform.openai.com",
		"openrouter-key":                 "openrouter.ai",
		"postman-api-key":                "learning.postman.com",
		"pypi-token":                     "docs.pypi.org",
		"rubygems-key":                   "guides.rubygems.org",
		"sendgrid-key":                   "www.twilio.com",
		"shopify-token":                  "shopify.dev",
		"slack-token":                    "docs.slack.dev",
		"slack-webhook":                  "slack.com",
		"stripe-key":                     "docs.stripe.com",
		"supabase-key":                   "supabase.com",
		"telegram-bot-token":             "core.telegram.org",
		"vault-token":                    "developer.hashicorp.com",
		"xai-key":                        "docs.grok.com",
	}
	generic := map[string]bool{"db-url-password": true, "private-key": true, "kubeconfig-credential": true}
	for _, d := range ruleDefs {
		t.Run(d.ID, func(t *testing.T) {
			if generic[d.ID] {
				if d.RotateURL != "" {
					t.Fatal("generic rule must not point at a specific provider")
				}
				return
			}
			want, ok := hosts[d.ID]
			if !ok {
				// New generic rules may omit the optional field. New links must be reviewed.
				if d.RotateURL != "" {
					t.Fatal("new rotation host needs review and a test entry")
				}
				return
			}
			if !validRotateURL(d.RotateURL) {
				t.Fatalf("invalid HTTPS rotation URL: %q", d.RotateURL)
			}
			u, err := url.Parse(d.RotateURL)
			if err != nil || u.Hostname() != want {
				t.Fatalf("rotation URL %q must use official host %q", d.RotateURL, want)
			}
			r, err := compileRule(d)
			if err != nil || r.RotateURL != d.RotateURL {
				t.Fatalf("compiled rule lost URL: %q (%v)", r.RotateURL, err)
			}
		})
	}
}

func TestRotationLinksTargetRevocationPages(t *testing.T) {
	want := map[string]string{
		"openai-key":   "https://platform.openai.com/api-keys",
		"notion-token": "https://www.notion.com/help/create-integrations-with-the-notion-api",
		"xai-key":      "https://docs.grok.com/console/faq/security",
	}
	for _, d := range ruleDefs {
		if expected, ok := want[d.ID]; ok {
			if d.RotateURL != expected {
				t.Errorf("%s rotation URL = %q, want %q", d.ID, d.RotateURL, expected)
			}
			delete(want, d.ID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing rules: %v", want)
	}
}

func TestRejectUnsafeRotateURLs(t *testing.T) {
	for _, raw := range []string{
		"http://docs.github.com/", "javascript:alert(1)", "//docs.github.com/",
		"https:///path", "https://user@docs.github.com/", "https://docs.github.com:8080/",
		"https://docs.github.com\\@other.example/", "https://docs.github.com/has space",
		"https://docs.github.com/has\nnewline",
	} {
		t.Run(raw, func(t *testing.T) {
			if validRotateURL(raw) {
				t.Fatalf("accepted unsafe URL %q", raw)
			}
			d := ruleDefs[0]
			d.RotateURL = raw
			if _, err := compileRule(d); err == nil || !strings.Contains(err.Error(), "rotate_url") {
				t.Fatalf("compileRule error = %v; want rotate_url error", err)
			}
		})
	}
}

func TestRotateURLReportAndJSON(t *testing.T) {
	home := t.TempDir()
	var lines []string
	var official string
	for _, d := range ruleDefs {
		if d.ID == "github-token" || d.ID == "db-url-password" {
			lines = append(lines, expandExample(d.Examples.Match[0].Text))
			if d.ID == "github-token" {
				official = d.RotateURL
			}
		}
	}
	p := writeLog(t, filepath.Join(home, "test.log"), strings.Join(lines, "\n")+"\n")
	var out, errOut bytes.Buffer
	if code := runScanTo(home, []string{p}, false, false, 0, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("scan exit = %d, expected findings", code)
	}
	if strings.Count(out.String(), "Revoke or rotate: ") != 1 ||
		!strings.Contains(out.String(), "\n"+strings.Repeat(" ", 41)+"Revoke or rotate: "+official+"\n") {
		t.Fatalf("report should include exactly the provider URL: %s", out.String())
	}
	out.Reset()
	if code := runScanTo(home, []string{p}, false, true, 0, false, nil, &out, &errOut); code != 1 {
		t.Fatalf("JSON scan exit = %d, expected findings", code)
	}
	var leaks []map[string]any
	if err := json.Unmarshal(out.Bytes(), &leaks); err != nil || len(leaks) != 2 {
		t.Fatalf("expected two JSON findings: %v (%s)", err, out.String())
	}
	for _, l := range leaks {
		if l["rule"] == "github-token" && l["rotate_url"] != official {
			t.Fatalf("provider URL missing: %+v", l)
		}
		if l["rule"] == "db-url-password" {
			if _, ok := l["rotate_url"]; ok {
				t.Fatal("generic finding must omit rotate_url")
			}
		}
	}
}
