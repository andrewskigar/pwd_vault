package cli

import (
	"strings"
	"testing"

	"nook/internal/domain"
)

// FuzzShellQuote checks the hint add --generate prints: for every valid
// entry name, sh must read the quoted form back as exactly that name, in one
// word, with nothing expanded; and the forms PowerShell supports must hold
// nothing it would expand or end the string at.
func FuzzShellQuote(f *testing.F) {
	for _, s := range []string{
		"mail", "-dash", "two words", "it's", "$HOME", "a`b", `back\slash`, "bang!",
		"100%", "caret^", "‘curly’", "“dq”", "café", "a\"b", "x'y$z",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		n, err := domain.NewName(s)
		if err != nil {
			return
		}
		name := n.String()
		quoted := shellQuote(name)

		word, ok := posixWord(quoted)
		if !ok {
			t.Fatalf("sh would expand, split or misparse %q (for %q)", quoted, name)
		}
		if word != name {
			t.Fatalf("sh reads %q as %q, want %q", quoted, word, name)
		}

		switch {
		case strings.HasPrefix(quoted, `"`):
			if inner := quoted[1 : len(quoted)-1]; strings.ContainsAny(inner, "$`\"“”„") {
				t.Fatalf("PowerShell would expand or end %q", quoted)
			}
		case strings.HasPrefix(quoted, "'") && !strings.ContainsAny(name, "'‘’‚‛"):
			if strings.ContainsAny(quoted[1:len(quoted)-1], "'‘’‚‛") {
				t.Fatalf("PowerShell would end %q early", quoted)
			}
		}
	})
}

// posixWord parses s as a single POSIX shell word and reports false if sh
// (or interactive bash) would split it, expand anything in it or reject it.
// Outside quotes it accepts only bytes that are never special.
func posixWord(s string) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			out.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case c == '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return "", false
			}
			inner := s[i+1 : i+1+j]
			// $ and ` expand, \ escapes, ! is history expansion in bash.
			if strings.ContainsAny(inner, "$`\\!") {
				return "", false
			}
			out.WriteString(inner)
			i += j + 2
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte("._@+=,:/-", c) >= 0:
			out.WriteByte(c)
			i++
		default:
			return "", false
		}
	}
	return out.String(), true
}
