package app_test

import (
	"errors"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func TestRenameKeepsEveryFieldAndStampsTheUpdate(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	sess := openWriter(t, store, masterCred())

	e, err := sess.Rename(t.Context(), mustName(t, "GITHUB"), mustName(t, "GitHub Work"))
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}

	if e.Name().String() != "GitHub Work" || e.Username() != "alice" || plainOf(t, e, domain.FieldPassword) != "pw-github" {
		t.Fatalf("renamed entry = %q user %q, want every field kept", e.Name(), e.Username())
	}
	if !e.CreatedAt().Equal(stamp) || !e.UpdatedAt().Equal(stamp.Add(1*60*60*1e9)) {
		t.Fatalf("times = %v / %v, want created kept and updated stamped", e.CreatedAt(), e.UpdatedAt())
	}
	if _, err := store.stored.Get(mustName(t, "github")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("the old name is still stored")
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}
}

func TestRenameRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		from, to string
		want     error
	}{
		{name: "missing entry", from: "nope", to: "x", want: domain.ErrNotFound},
		{name: "onto another entry", from: "github", to: "Other", want: domain.ErrDuplicate},
		{name: "to the same name", from: "github", to: "github", want: app.ErrNoChanges},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := withGithub(t)
			if err := store.stored.Add(entryNamed(t, "other", "o")); err != nil {
				t.Fatal(err)
			}
			sess := openWriter(t, store, masterCred())

			_, err := sess.Rename(t.Context(), mustName(t, tt.from), mustName(t, tt.to))

			if !errors.Is(err, tt.want) {
				t.Fatalf("Rename = %v, want %v", err, tt.want)
			}
			if store.saves != 0 {
				t.Fatalf("saves = %d, want 0", store.saves)
			}
		})
	}
}

func TestRenameReplaysOnlyWhileBothNamesAreUntouched(t *testing.T) {
	t.Parallel()

	t.Run("an unrelated commit is kept", func(t *testing.T) {
		store := withGithub(t)
		store.before = once(addsOther(t))
		sess := openWriter(t, store, masterCred())
		if _, err := sess.Rename(t.Context(), mustName(t, "github"), mustName(t, "gh")); err != nil {
			t.Fatalf("Rename: %v", err)
		}
		if _, err := store.stored.Get(mustName(t, "other")); err != nil {
			t.Fatal("the other writer's entry was lost")
		}
	})

	t.Run("someone took the new name meanwhile", func(t *testing.T) {
		store := withGithub(t)
		store.before = once(func(v *domain.Vault) {
			if err := v.Add(entryNamed(t, "gh", "theirs")); err != nil {
				t.Fatal(err)
			}
		})
		sess := openWriter(t, store, masterCred())
		_, err := sess.Rename(t.Context(), mustName(t, "github"), mustName(t, "gh"))
		if !errors.Is(err, app.ErrVaultChanged) {
			t.Fatalf("Rename = %v, want ErrVaultChanged", err)
		}
	})
}
