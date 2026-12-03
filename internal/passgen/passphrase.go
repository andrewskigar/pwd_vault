package passgen

import (
	_ "embed"
	"fmt"
	"io"
	"strings"
	"sync"

	"save_pwd/internal/domain"
)

// Passphrase bounds, in words. With wordCount (2048) words each word adds 11
// bits: the default of 6 gives 66 bits, and under WeakBelowWords (55 bits)
// a passphrase is accepted but flagged.
const (
	MinWords       = 4
	MaxWords       = 20
	DefaultWords   = 6
	WeakBelowWords = 5
	// Separator joins the words: it reads well and every keyboard has it.
	Separator = '-'

	wordCount   = 2048
	maxWordSize = 8
)

//go:embed words.txt
var wordsFile string

// words is the embedded list: wordCount common English words of 3 to 8
// lowercase letters, one per line, unique.
var words = sync.OnceValue(func() []string { return strings.Fields(wordsFile) })

// NewPassphrasePolicy returns a policy for n words drawn uniformly from the
// built-in list and joined by Separator; an error wrapping domain.ErrInvalid
// when n is outside MinWords..MaxWords.
func NewPassphrasePolicy(n int) (Policy, error) {
	if n < MinWords || n > MaxWords {
		return Policy{}, fmt.Errorf("words %d must be between %d and %d: %w", n, MinWords, MaxWords, domain.ErrInvalid)
	}
	return Policy{words: n}, nil
}

// passphrase draws p.words words and joins them. The buffer's capacity is
// fixed up front so append never reallocates, and it is wiped on any error.
func (g *Generator) passphrase(p Policy) ([]byte, error) {
	list := words()
	out := make([]byte, 0, p.words*maxWordSize+p.words-1)
	for i := range p.words {
		j, err := g.wideIndex(len(list))
		if err != nil {
			clear(out)
			return nil, err
		}
		if i > 0 {
			out = append(out, Separator)
		}
		out = append(out, list[j]...)
	}
	return out, nil
}

// wideIndex is index for n up to 65536: two bytes at a time, rejecting the
// values of the incomplete last block of n, so there is no modulo bias.
func (g *Generator) wideIndex(n int) (int, error) {
	if n < 1 || n > 1<<16 {
		return 0, fmt.Errorf("index range %d outside 1..65536", n)
	}
	limit := 1<<16 - (1<<16)%n
	var b [2]byte
	defer clear(b[:])
	for {
		if _, err := io.ReadFull(g.rand, b[:]); err != nil {
			return 0, fmt.Errorf("read randomness: %w", err)
		}
		if v := int(b[0])<<8 | int(b[1]); v < limit {
			return v % n, nil
		}
	}
}
