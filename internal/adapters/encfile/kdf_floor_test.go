package encfile

import (
	"path/filepath"
	"testing"

	"save_pwd/internal/app"
)

// A save with the master password re-wraps the vault key with the stronger of
// the saving store's params and the file's own, field by field, so a vault
// tuned up at init is never weakened by a later command with the defaults.
func TestMasterSavesNeverLowerTheStoredKDFCost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		stored, store Params
		want          Params
	}{
		{
			name:   "a cheaper saving store keeps the stored cost",
			stored: Params{Time: 4, MemoryKiB: 256, Threads: 2},
			store:  Params{Time: 1, MemoryKiB: 64, Threads: 1},
			want:   Params{Time: 4, MemoryKiB: 256, Threads: 2},
		},
		{
			name:   "a stronger saving store raises it",
			stored: Params{Time: 1, MemoryKiB: 64, Threads: 1},
			store:  Params{Time: 2, MemoryKiB: 128, Threads: 2},
			want:   Params{Time: 2, MemoryKiB: 128, Threads: 2},
		},
		{
			name:   "each field takes the larger value",
			stored: Params{Time: 4, MemoryKiB: 64, Threads: 1},
			store:  Params{Time: 1, MemoryKiB: 256, Threads: 4},
			want:   Params{Time: 4, MemoryKiB: 256, Threads: 4},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v.db")
			if err := New(path, tt.stored).Create(t.Context(), firstPassword()); err != nil {
				t.Fatal(err)
			}
			store := New(path, tt.store)
			v, _, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
			if err != nil {
				t.Fatal(err)
			}

			if err := store.Save(t.Context(), app.MasterCredential(firstPassword()), v); err != nil {
				t.Fatalf("Save: %v", err)
			}

			if got := headerParams(mustRead(t, path)); got != tt.want {
				t.Fatalf("header params = %+v, want %+v", got, tt.want)
			}
			if _, _, err := store.Rekey(t.Context(), app.NewMasterPassword([]byte("next password")), v); err != nil {
				t.Fatalf("Rekey: %v", err)
			}
			if got := headerParams(mustRead(t, path)); got != tt.want {
				t.Fatalf("header params after Rekey = %+v, want %+v", got, tt.want)
			}
		})
	}
}
