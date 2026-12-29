package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func BenchmarkScanBaseline(b *testing.B) {
	dir := b.TempDir()
	// Synthetic fixtures only (no real credentials).
	payload := `{"msg":"AKIAIOSFODNN7EXAMPLE ghp_000000000000000000000000000000000000 img=` +
		strings.Repeat("A", 2*1024*1024) + "\"}\n"

	files := make([]File, 0, 200)
	for i := 0; i < 200; i++ {
		p := filepath.Join(dir, fmt.Sprintf("session-%03d.jsonl", i))
		if err := os.WriteFile(p, []byte(payload), 0o600); err != nil {
			b.Fatal(err)
		}
		files = append(files, File{
			Agent: "Claude Code",
			Path:  p,
			Size:  int64(len(payload)),
		})
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = Scan(files)
	}
}
