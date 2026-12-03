package passgen

import (
	"bytes"
	"testing"
)

// Fed every byte value once, index must return each value in [0, n) exactly
// as often as every other: the bytes that would favour the low values are
// rejected, not folded in with a modulo.
func TestIndexIsExactlyUniformOverEveryByte(t *testing.T) {
	t.Parallel()

	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	for n := 1; n <= 256; n++ {
		src := bytes.NewReader(every)
		g := New(src)
		counts := make([]int, n)
		draws := 256 / n * n // the bytes below the rejection limit
		for range draws {
			v, err := g.index(n)
			if err != nil {
				t.Fatalf("n=%d: index: %v", n, err)
			}
			if v < 0 || v >= n {
				t.Fatalf("n=%d: index returned %d", n, v)
			}
			counts[v]++
		}
		for v, c := range counts {
			if c != 256/n {
				t.Fatalf("n=%d: value %d drawn %d times, want %d", n, v, c, 256/n)
			}
		}
		// What is left of the 256 bytes is exactly the rejected tail, so one
		// more draw finds no acceptable byte and fails.
		if _, err := g.index(n); err == nil {
			t.Fatalf("n=%d: drew a value from the rejected bytes %d..255", n, draws)
		}
	}
}

func TestIndexRefusesARangeItCannotDrawUniformly(t *testing.T) {
	t.Parallel()

	g := New(bytes.NewReader(make([]byte, 16)))
	for _, n := range []int{0, -1, 257} {
		if _, err := g.index(n); err == nil {
			t.Errorf("index(%d) returned no error", n)
		}
	}
}
