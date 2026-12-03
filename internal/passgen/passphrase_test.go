package passgen

import (
	"bytes"
	"crypto/rand"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestWordListIs2048UniqueShortLowercaseWords(t *testing.T) {
	t.Parallel()

	list := words()
	if len(list) != wordCount {
		t.Fatalf("the list has %d words, want %d (11 bits each)", len(list), wordCount)
	}
	valid := regexp.MustCompile(`^[a-z]{3,8}$`)
	seen := map[string]bool{}
	for _, w := range list {
		if !valid.MatchString(w) {
			t.Errorf("%q is not 3 to 8 lowercase letters", w)
		}
		if seen[w] {
			t.Errorf("%q is listed twice", w)
		}
		seen[w] = true
	}
	if len(maxWord(list)) > maxWordSize {
		t.Fatalf("a word is longer than maxWordSize %d", maxWordSize)
	}
}

func maxWord(list []string) string {
	return slices.MaxFunc(list, func(a, b string) int { return len(a) - len(b) })
}

func TestPassphraseIsWordsFromTheListJoinedByHyphens(t *testing.T) {
	t.Parallel()

	for _, n := range []int{MinWords, DefaultWords, MaxWords} {
		p, err := NewPassphrasePolicy(n)
		if err != nil {
			t.Fatal(err)
		}
		pw, err := New(rand.Reader).Generate(p)
		if err != nil {
			t.Fatalf("Generate(%d words): %v", n, err)
		}
		parts := strings.Split(string(pw.Bytes()), string(Separator))
		if len(parts) != n {
			t.Fatalf("%q has %d words, want %d", pw.Bytes(), len(parts), n)
		}
		for _, w := range parts {
			if !slices.Contains(words(), w) {
				t.Fatalf("%q is not on the list", w)
			}
		}
		pw.Wipe()
	}
}

func TestNewPassphrasePolicyBoundsAndWeakness(t *testing.T) {
	t.Parallel()

	for _, n := range []int{MinWords - 1, MaxWords + 1, 0, -6} {
		if _, err := NewPassphrasePolicy(n); err == nil {
			t.Errorf("NewPassphrasePolicy(%d) accepted", n)
		}
	}
	for n, weak := range map[int]bool{4: true, 5: false, 6: false} {
		p, _ := NewPassphrasePolicy(n)
		if p.IsWeak() != weak || p.Words() != n || p.Length() != 0 {
			t.Errorf("%d words: IsWeak %v, Words %d, Length %d", n, p.IsWeak(), p.Words(), p.Length())
		}
	}
}

// Fed every two-byte value once, wideIndex returns each value in [0, n)
// exactly as often as every other, and nothing from the rejected tail.
func TestWideIndexIsExactlyUniformOverEveryPair(t *testing.T) {
	t.Parallel()

	every := make([]byte, 0, 2<<16)
	for v := range 1 << 16 {
		every = append(every, byte(v>>8), byte(v))
	}
	for _, n := range []int{1, 3, 1000, wordCount, 1 << 16} {
		g := New(bytes.NewReader(every))
		counts := make([]int, n)
		draws := (1 << 16) / n * n
		for range draws {
			v, err := g.wideIndex(n)
			if err != nil {
				t.Fatalf("n=%d: %v", n, err)
			}
			counts[v]++
		}
		for v, c := range counts {
			if c != (1<<16)/n {
				t.Fatalf("n=%d: value %d drawn %d times, want %d", n, v, c, (1<<16)/n)
			}
		}
		if _, err := g.wideIndex(n); err == nil {
			t.Fatalf("n=%d: drew a value from the rejected tail", n)
		}
	}
	if _, err := New(bytes.NewReader(every)).wideIndex(1<<16 + 1); err == nil {
		t.Fatal("wideIndex accepted a range above 65536")
	}
}

type dryAfter struct {
	data []byte
}

func (r *dryAfter) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, errors.New("entropy unavailable")
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// The source can run dry at any word: the call fails and returns nothing.
func TestPassphraseFailsWhereverTheSourceRunsDry(t *testing.T) {
	t.Parallel()

	p, _ := NewPassphrasePolicy(DefaultWords)
	// Two bytes per word, none rejected (all below the limit).
	for cut := range 2 * DefaultWords {
		got, err := New(&dryAfter{data: make([]byte, cut)}).Generate(p)
		if err == nil || !got.IsZero() {
			t.Fatalf("cut after %d bytes: %q, %v; want an error and nothing", cut, got.Bytes(), err)
		}
	}
	got, err := New(&dryAfter{data: make([]byte, 2*DefaultWords)}).Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	// All-zero bytes pick the first word every time.
	if want := strings.Repeat(words()[0]+"-", DefaultWords-1) + words()[0]; string(got.Bytes()) != want {
		t.Fatalf("got %q, want %q", got.Bytes(), want)
	}
}
