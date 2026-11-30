package encfile

import (
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"
)

// Calibrate makes Create tune the Argon2id cost to this machine: one
// derivation should take about target, never less than the store's params
// (calibrate). Zero leaves the params as given, which is what tests want. It
// returns s, so main can write encfile.New(path, p).Calibrate(time.Second).
//
// Only Create calibrates. Later saves keep the stored cost or raise it, never
// lower it (wrapParams), so the cost chosen at init stays.
func (s *Store) Calibrate(target time.Duration) *Store {
	s.calibrateTo = target
	return s
}

// KDFSummary describes the cost the last Create chose by calibrating, such as
// "Argon2id with 256 MiB of memory, 16 passes and 4 threads, about 900ms on
// this machine", or "" when it did not calibrate.
func (s *Store) KDFSummary() string { return s.summary }

// calibrate scales base up until one derivation should take about target,
// from one measurement of base (Argon2id's time grows with passes times
// memory). Memory doubles first, up to the cap decodeHeader accepts, because
// memory is what makes guessing on GPUs and ASICs expensive; the passes take
// the rest, up to their cap. A base that already takes target or longer, or
// a failed measurement, is returned unchanged.
func calibrate(base Params, target time.Duration, measure func(Params) time.Duration) Params {
	d := measure(base)
	if d <= 0 || d >= target {
		return base
	}
	p := base
	factor := float64(target) / float64(d)
	for factor >= 2 && uint64(p.MemoryKiB)*2 <= maxMemoryKiB {
		p.MemoryKiB *= 2
		factor /= 2
	}
	if t := float64(p.Time) * factor; t > float64(p.Time) {
		p.Time = uint32(min(t, maxTime))
	}
	return p
}

// estimate is how long one derivation with p should take, from base's d.
func estimate(base, p Params, d time.Duration) time.Duration {
	work := float64(p.Time) * float64(p.MemoryKiB) / (float64(base.Time) * float64(base.MemoryKiB))
	return time.Duration(work * float64(d)).Round(10 * time.Millisecond)
}

// measureKDF times one real derivation with p, over a throwaway password
// and salt.
func measureKDF(p Params) time.Duration {
	var salt [saltSize]byte
	start := time.Now()
	key := argon2.IDKey([]byte("calibration"), salt[:], p.Time, p.MemoryKiB, p.Threads, keySize)
	elapsed := time.Since(start)
	clear(key)
	return elapsed
}

func describeParams(p Params, took time.Duration) string {
	memory := fmt.Sprintf("%d KiB", p.MemoryKiB)
	if p.MemoryKiB%1024 == 0 {
		memory = fmt.Sprintf("%d MiB", p.MemoryKiB/1024)
	}
	return fmt.Sprintf("Argon2id with %s of memory, %s and %s, about %s on this machine",
		memory, count(int(p.Time), "pass", "passes"), count(int(p.Threads), "thread", "threads"), took)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
