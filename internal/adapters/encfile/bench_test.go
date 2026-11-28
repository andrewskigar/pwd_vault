package encfile_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// The benchmarks run at the production Argon2id cost, so they measure what a
// real command pays; the cheap params of the other tests would hide the KDF.

func benchMaster() app.MasterPassword {
	return app.NewMasterPassword([]byte("bench master password"))
}

// benchVault creates an empty vault at DefaultParams in a temp dir and returns
// its path.
func benchVault(b *testing.B) string {
	b.Helper()
	path := filepath.Join(b.TempDir(), "vault.db")
	store := encfile.New(path, encfile.DefaultParams())
	if err := store.Create(b.Context(), benchMaster(), domain.NewVault()); err != nil {
		b.Fatalf("Create: %v", err)
	}
	return path
}

// benchDraft is the fixed, valid entry every add round trip adds.
func benchDraft(b *testing.B) app.EntryDraft {
	b.Helper()
	name, err := domain.NewName("bench-site")
	if err != nil {
		b.Fatalf("NewName: %v", err)
	}
	pw, err := domain.NewPassword("bench entry password")
	if err != nil {
		b.Fatalf("NewPassword: %v", err)
	}
	return app.EntryDraft{
		Name:     name,
		Kind:     domain.KindSite,
		Username: "bench-user",
		Password: pw,
		URL:      "https://bench.example",
	}
}

func benchClock() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }

func BenchmarkLoad(b *testing.B) {
	store := encfile.New(benchVault(b), encfile.DefaultParams())
	mp := benchMaster()
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := store.Load(b.Context(), app.MasterCredential(mp)); err != nil {
			b.Fatalf("Load: %v", err)
		}
	}
}

// BenchmarkSave times what a CLI mutation pays after unlocking: one Load in
// setup, then a Save of the loaded vault per iteration.
func BenchmarkSave(b *testing.B) {
	store := encfile.New(benchVault(b), encfile.DefaultParams())
	mp := benchMaster()
	v, _, err := store.Load(b.Context(), app.MasterCredential(mp))
	if err != nil {
		b.Fatalf("Load: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := store.Save(b.Context(), app.MasterCredential(mp), v); err != nil {
			b.Fatalf("Save: %v", err)
		}
	}
}

// BenchmarkAddRoundTrip times one `add` command's store work: Open (Load)
// plus Session.Add (Save) through a fresh store. Each iteration starts from
// the pristine vault bytes, so the same entry is added every time without
// ErrDuplicate and the vault never grows.
func BenchmarkAddRoundTrip(b *testing.B) {
	path := benchVault(b)
	pristine, err := os.ReadFile(path)
	if err != nil {
		b.Fatalf("read pristine vault: %v", err)
	}
	mp := benchMaster()
	draft := benchDraft(b)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		if err := os.WriteFile(path, pristine, 0o600); err != nil {
			b.Fatalf("restore pristine vault: %v", err)
		}
		b.StartTimer()
		store := encfile.New(path, encfile.DefaultParams())
		session, err := app.NewService(store, benchClock).Open(b.Context(), app.MasterCredential(mp))
		if err != nil {
			b.Fatalf("Open: %v", err)
		}
		if _, err := session.Add(b.Context(), draft); err != nil {
			b.Fatalf("Add: %v", err)
		}
	}
}
