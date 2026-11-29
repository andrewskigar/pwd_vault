// linkcheck reports Markdown links whose file or #anchor does not exist.
// It runs in CI over the docs: go run ./scripts/linkcheck README.md SECURITY.md docs/*.md docs/adr/*.md CONTEXT.md
// Anchors follow GitHub's heading ids: lower case, spaces to hyphens, other
// punctuation dropped, and -1, -2 for repeats.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

var (
	linkRE    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRE = regexp.MustCompile(`^#{1,6}\s+(.*)$`)
)

func slug(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	var b strings.Builder
	for _, r := range h {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	return b.String()
}

func anchors(path string) map[string]bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	inCode := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "```") {
			inCode = !inCode
			continue
		}
		if m := headingRE.FindStringSubmatch(line); m != nil && !inCode {
			s := slug(m[1])
			for i := 0; set[s]; i++ {
				s = fmt.Sprintf("%s-%d", slug(m[1]), i+1)
			}
			set[s] = true
		}
	}
	return set
}

func main() {
	broken := 0
	for _, file := range os.Args[1:] {
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Println("cannot read", file)
			broken++
			continue
		}
		inCode := false
		for n, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "```") {
				inCode = !inCode
			}
			if inCode {
				continue
			}
			for _, m := range linkRE.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				path, anchor, _ := strings.Cut(target, "#")
				resolved := file
				if path != "" {
					resolved = filepath.Join(filepath.Dir(file), path)
					if _, err := os.Stat(resolved); err != nil {
						fmt.Printf("%s:%d: missing file %s\n", file, n+1, target)
						broken++
						continue
					}
				}
				if anchor != "" && !anchors(resolved)[anchor] {
					fmt.Printf("%s:%d: missing anchor %s\n", file, n+1, target)
					broken++
				}
			}
		}
	}
	fmt.Printf("%d broken links\n", broken)
	if broken > 0 {
		os.Exit(1)
	}
}
