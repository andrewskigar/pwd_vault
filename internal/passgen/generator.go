package passgen

import (
	"fmt"
	"io"
	"strings"

	"save_pwd/internal/domain"
)

const (
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{};:,.?/~"
	ambiguousChars = "O0o1lI"
)

// Generator draws passwords from an injected randomness source.
type Generator struct {
	rand io.Reader
}

// New returns a Generator reading from r. Production code passes
// crypto/rand.Reader; there is deliberately no fallback source.
func New(r io.Reader) *Generator {
	return &Generator{rand: r}
}

// Generate picks one character from each enabled class, fills the rest from
// their union, then shuffles, so every enabled class is guaranteed to appear;
// for a passphrase policy it draws and joins words instead.
// The password is never a string: the returned Secret owns the buffer it was
// built in, and the caller wipes it; on any error the buffer is wiped here.
func (g *Generator) Generate(p Policy) (domain.Secret, error) {
	draw := g.draw
	if p.words > 0 {
		draw = g.passphrase
	}
	out, err := draw(p)
	if err != nil {
		return domain.Secret{}, err
	}
	return domain.NewPassword(out)
}

// draw fills and shuffles the password bytes; on error it wipes what it drew.
func (g *Generator) draw(p Policy) ([]byte, error) {
	sets := p.alphabets()
	// Capacity is fixed up front so append never reallocates and leaves an
	// unwiped copy behind.
	out := make([]byte, 0, p.length)
	for _, set := range sets {
		c, err := g.pick(set)
		if err != nil {
			clear(out)
			return nil, err
		}
		out = append(out, c)
	}
	union := strings.Join(sets, "")
	for len(out) < p.length {
		c, err := g.pick(union)
		if err != nil {
			clear(out)
			return nil, err
		}
		out = append(out, c)
	}
	if err := g.shuffle(out); err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

func (g *Generator) pick(set string) (byte, error) {
	i, err := g.index(len(set))
	if err != nil {
		return 0, err
	}
	return set[i], nil
}

// shuffle is a Fisher-Yates shuffle with uniform indices.
func (g *Generator) shuffle(b []byte) error {
	for i := len(b) - 1; i > 0; i-- {
		j, err := g.index(i + 1)
		if err != nil {
			return err
		}
		b[i], b[j] = b[j], b[i]
	}
	return nil
}

// index returns a uniform value in [0, n) for n in 1..256. It draws one byte
// at a time and rejects bytes from the incomplete last block of n values, so
// there is no modulo bias. The byte is wiped once used: unlike a math/big
// value, it leaves no copy of the password's randomness on the heap.
func (g *Generator) index(n int) (int, error) {
	if n < 1 || n > 256 {
		return 0, fmt.Errorf("index range %d outside 1..256", n)
	}
	limit := 256 - 256%n // the largest multiple of n not above 256
	var b [1]byte
	defer clear(b[:])
	for {
		if _, err := io.ReadFull(g.rand, b[:]); err != nil {
			return 0, fmt.Errorf("read randomness: %w", err)
		}
		if v := int(b[0]); v < limit {
			return v % n, nil
		}
	}
}

// alphabets returns the character set of each enabled class, in a fixed order.
func (p Policy) alphabets() []string {
	var sets []string
	for _, c := range [...]Classes{Lower, Upper, Digits, Symbols} {
		if p.classes&c == 0 {
			continue
		}
		sets = append(sets, p.filter(charsOf(c)))
	}
	return sets
}

func (p Policy) filter(set string) string {
	if p.ambiguity != ExcludeAmbiguous {
		return set
	}
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(ambiguousChars, r) {
			return -1
		}
		return r
	}, set)
}

func charsOf(c Classes) string {
	switch c {
	case Lower:
		return lowerChars
	case Upper:
		return upperChars
	case Digits:
		return digitChars
	case Symbols:
		return symbolChars
	}
	return ""
}
