package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The ids GitHub gives these headings, which the docs' #anchors use.
func TestSlugMatchesGitHubHeadingIDs(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"Install":                       "install",
		"  Quick start  ":               "quick-start",
		"ADR-0006: per-entry sealing":   "adr-0006-per-entry-sealing",
		"`save_pwd get` and --field":    "save_pwd-get-and---field",
		"What's in the file?":           "whats-in-the-file",
		"Ünïcode letters stay":          "ünïcode-letters-stay",
		"Two  spaces":                   "two--spaces",
		"Status: accepted (2026-11-20)": "status-accepted-2026-11-20",
	}
	for in, want := range tests {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnchorsNumbersRepeatsAndSkipsCodeBlocks(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "doc.md")
	doc := "# Title\n" +
		"## Usage\n" +
		"text with a # that is not a heading\n" +
		"```sh\n" +
		"# a shell comment, not a heading\n" +
		"```\n" +
		"## Usage\n" +
		"###### Usage\n" +
		"####### seven hashes is not a heading\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	got := anchors(path)

	want := map[string]bool{"title": true, "usage": true, "usage-1": true, "usage-2": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("anchors = %v, want %v", got, want)
	}
	if anchors(filepath.Join(t.TempDir(), "missing.md")) != nil {
		t.Fatal("a missing file has anchors")
	}
}
