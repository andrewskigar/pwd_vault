package domain_test

import (
	"errors"
	"testing"

	"save_pwd/internal/domain"
)

func vaultOf(t *testing.T, names ...string) domain.Vault {
	t.Helper()
	v := domain.NewVault()
	for _, n := range names {
		f := validFields(t)
		name, err := domain.NewName(n)
		if err != nil {
			t.Fatal(err)
		}
		f.Name = name
		e, err := domain.NewEntry(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

func renamed(t *testing.T, v domain.Vault, from, to string) domain.Entry {
	t.Helper()
	fromName, _ := domain.NewName(from)
	toName, err := domain.NewName(to)
	if err != nil {
		t.Fatal(err)
	}
	e, err := v.Get(fromName)
	if err != nil {
		t.Fatal(err)
	}
	f := e.Fields()
	f.Name = toName
	out, err := domain.NewEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func name(t *testing.T, s string) domain.Name {
	t.Helper()
	n, err := domain.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestVaultRenameMovesTheEntryAtomically(t *testing.T) {
	t.Parallel()

	t.Run("to a free name", func(t *testing.T) {
		v := vaultOf(t, "github", "gitlab")
		if err := v.Rename(name(t, "github"), renamed(t, v, "github", "GitHub Work")); err != nil {
			t.Fatalf("Rename: %v", err)
		}
		if _, err := v.Get(name(t, "github")); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("old name still there: %v", err)
		}
		if e, err := v.Get(name(t, "github work")); err != nil || e.Name().String() != "GitHub Work" {
			t.Fatalf("new name = %v, %v", e.Name(), err)
		}
		if v.Len() != 2 {
			t.Fatalf("Len = %d, want 2", v.Len())
		}
	})

	t.Run("changing only the case", func(t *testing.T) {
		v := vaultOf(t, "github")
		if err := v.Rename(name(t, "github"), renamed(t, v, "github", "GitHub")); err != nil {
			t.Fatalf("Rename: %v", err)
		}
		if e, _ := v.Get(name(t, "github")); e.Name().String() != "GitHub" {
			t.Fatalf("display name = %q, want GitHub", e.Name())
		}
	})

	t.Run("onto another entry's name changes nothing", func(t *testing.T) {
		v := vaultOf(t, "github", "gitlab")
		err := v.Rename(name(t, "github"), renamed(t, v, "github", "GitLab"))
		if !errors.Is(err, domain.ErrDuplicate) {
			t.Fatalf("Rename = %v, want ErrDuplicate", err)
		}
		if _, err := v.Get(name(t, "github")); err != nil {
			t.Fatalf("the refused rename removed the entry: %v", err)
		}
	})

	t.Run("a missing entry", func(t *testing.T) {
		v := vaultOf(t, "gitlab")
		other := vaultOf(t, "github")
		if err := v.Rename(name(t, "github"), renamed(t, other, "github", "x")); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Rename = %v, want ErrNotFound", err)
		}
	})
}
