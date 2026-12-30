package main

import (
	"strings"
	"testing"
)

func TestLeftoverError(t *testing.T) {
	for _, cmd := range []string{"scan", "fix", "serve", "sources", "rules"} {
		if msg := leftoverError(cmd, []string{"./logs"}); !strings.Contains(msg, `"./logs"`) {
			t.Errorf("%s: message should name the argument, got %q", cmd, msg)
		}
		if msg := leftoverError(cmd, nil); msg != "" {
			t.Errorf("%s: want no message, got %q", cmd, msg)
		}
	}
	for _, cmd := range []string{"scan", "fix", "serve"} {
		if msg := leftoverError(cmd, []string{"x"}); !strings.Contains(msg, "--path") {
			t.Errorf("%s: should suggest --path, got %q", cmd, msg)
		}
	}
}
