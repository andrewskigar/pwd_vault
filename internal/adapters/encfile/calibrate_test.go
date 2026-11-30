package encfile

import (
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/app"
)

// linearCost is a fake clock for Argon2id: time proportional to passes times
// memory, base taking d.
func linearCost(base Params, d time.Duration) func(Params) time.Duration {
	return func(p Params) time.Duration {
		work := float64(p.Time) * float64(p.MemoryKiB) / (float64(base.Time) * float64(base.MemoryKiB))
		return time.Duration(work * float64(d))
	}
}

func TestCalibrateRaisesMemoryFirstThenPasses(t *testing.T) {
	t.Parallel()

	base := DefaultParams() // 3 passes, 64 MiB, 4 threads
	tests := []struct {
		name     string
		measured time.Duration
		want     Params
	}{
		{name: "already at the target", measured: time.Second, want: base},
		{name: "slower than the target never goes below the base", measured: 3 * time.Second, want: base},
		{name: "twice as fast doubles the memory", measured: 500 * time.Millisecond,
			want: Params{Time: 3, MemoryKiB: 128 * 1024, Threads: 4}},
		{name: "eight times as fast: memory to the cap, then passes", measured: 125 * time.Millisecond,
			want: Params{Time: 6, MemoryKiB: 256 * 1024, Threads: 4}},
		{name: "a very fast machine stops at the bounds", measured: time.Millisecond,
			want: Params{Time: maxTime, MemoryKiB: maxMemoryKiB, Threads: 4}},
		{name: "a failed measurement keeps the base", measured: 0, want: base},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calibrate(base, time.Second, linearCost(base, tt.measured))
			if got != tt.want {
				t.Fatalf("calibrate = %+v, want %+v", got, tt.want)
			}
			if !got.withinBounds() {
				t.Fatalf("calibrated params %+v are outside what decodeHeader accepts", got)
			}
		})
	}
}

func TestCreateWithCalibrationWritesTheTunedCost(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	base := Params{Time: 1, MemoryKiB: 64, Threads: 1}
	store := New(path, base).Calibrate(time.Second)
	store.measure = linearCost(base, 250*time.Millisecond)

	if err := store.Create(t.Context(), firstPassword()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	want := Params{Time: 1, MemoryKiB: 256, Threads: 1}
	if got := headerParams(mustRead(t, path)); got != want {
		t.Fatalf("header params = %+v, want %+v", got, want)
	}
	if got := store.KDFSummary(); got != "Argon2id with 256 KiB of memory, 1 pass and 1 thread, about 1s on this machine" {
		t.Fatalf("KDFSummary = %q", got)
	}
	if _, _, err := New(path, base).Load(t.Context(), app.MasterCredential(firstPassword())); err != nil {
		t.Fatalf("the tuned vault does not open: %v", err)
	}
}

func TestCreateWithoutCalibrationKeepsTheGivenCost(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	store := New(path, cheapCost)
	store.measure = func(Params) time.Duration {
		t.Fatal("measured without Calibrate")
		return 0
	}

	if err := store.Create(t.Context(), firstPassword()); err != nil {
		t.Fatal(err)
	}
	if got := headerParams(mustRead(t, path)); got != cheapCost {
		t.Fatalf("header params = %+v, want %+v", got, cheapCost)
	}
	if store.KDFSummary() != "" {
		t.Fatal("KDFSummary is set without a calibration")
	}
}

func TestKDFSummaryNamesMiBAndPlurals(t *testing.T) {
	t.Parallel()

	got := describeParams(Params{Time: 16, MemoryKiB: 256 * 1024, Threads: 4}, 900*time.Millisecond)
	if want := "Argon2id with 256 MiB of memory, 16 passes and 4 threads, about 900ms on this machine"; got != want {
		t.Fatalf("describeParams = %q, want %q", got, want)
	}
}
