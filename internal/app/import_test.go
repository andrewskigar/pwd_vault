package app_test

import (
	"errors"
	"strings"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func item(t *testing.T, origin, name, username, password string) app.ImportItem {
	t.Helper()
	return app.ImportItem{Origin: origin, Draft: app.EntryDraft{
		Name: mustName(t, name), Kind: domain.KindSite, Username: username, Password: secretOf(t, domain.FieldPassword, password),
	}}
}

func TestPlanImportAddsRenamesAndSkipsIdenticalEntries(t *testing.T) {
	t.Parallel()

	store := withGithub(t) // github: user alice, password pw-github
	sess := openWriter(t, store, masterCred())

	plan, err := sess.PlanImport([]app.ImportItem{
		item(t, "row 2", "gitlab", "bob", "pw1"),
		item(t, "row 3", "GitHub", "alice", "pw-github"), // identical to the stored one
		item(t, "row 4", "github", "carol", "pw2"),       // same name, other account
		item(t, "row 5", "gitlab", "dave", "pw3"),        // same name as row 2
	}, app.DuplicateRename)
	if err != nil {
		t.Fatalf("PlanImport: %v", err)
	}

	var added []string
	for _, e := range plan.Add {
		added = append(added, e.Name().String()+"/"+e.Username())
	}
	if got, want := strings.Join(added, ","), "gitlab/bob,github (2)/carol,gitlab (2)/dave"; got != want {
		t.Fatalf("added = %q, want %q", got, want)
	}
	if got := names(plan.Present); got != "GitHub" {
		t.Fatalf("present = %q, want GitHub", got)
	}
	if len(plan.Renamed) != 2 || plan.Renamed[0].From.String() != "github" || plan.Renamed[0].To.String() != "github (2)" {
		t.Fatalf("renamed = %+v", plan.Renamed)
	}
	if store.saves != 0 {
		t.Fatal("planning saved")
	}
	for _, e := range plan.Add {
		if !e.CreatedAt().Equal(stamp.Add(60 * 60 * 1e9)) {
			t.Fatalf("%s created %v, want the clock's now", e.Name(), e.CreatedAt())
		}
	}
}

func TestPlanImportPolicies(t *testing.T) {
	t.Parallel()

	items := func(t *testing.T) []app.ImportItem {
		return []app.ImportItem{item(t, "row 2", "new", "n", "p"), item(t, "row 3", "github", "carol", "pw2")}
	}

	t.Run("skip", func(t *testing.T) {
		sess := openWriter(t, withGithub(t), masterCred())
		plan, err := sess.PlanImport(items(t), app.DuplicateSkip)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Add) != 1 || names(plan.Skipped) != "github" {
			t.Fatalf("add %d, skipped %q; want new added and github skipped", len(plan.Add), names(plan.Skipped))
		}
	})

	t.Run("fail", func(t *testing.T) {
		sess := openWriter(t, withGithub(t), masterCred())
		_, err := sess.PlanImport(items(t), app.DuplicateFail)
		if !errors.Is(err, domain.ErrDuplicate) || !strings.HasPrefix(err.Error(), "row 3: ") {
			t.Fatalf("PlanImport = %v, want a row 3 ErrDuplicate", err)
		}
	})
}

func TestPlanImportRejectsAnInvalidEntryNamingItsOrigin(t *testing.T) {
	t.Parallel()

	sess := openWriter(t, withGithub(t), masterCred())
	bad := item(t, "row 9", "x", strings.Repeat("u", 300), "p")

	_, err := sess.PlanImport([]app.ImportItem{bad}, app.DuplicateRename)

	if !errors.Is(err, domain.ErrInvalid) || !strings.HasPrefix(err.Error(), "row 9: ") {
		t.Fatalf("PlanImport = %v, want a row 9 ErrInvalid", err)
	}
}

func TestPlanImportShortensALongNameToFitTheSuffix(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("n", 128)
	store := withGithub(t)
	if err := store.stored.Add(entryNamed(t, long, "a")); err != nil {
		t.Fatal(err)
	}
	sess := openWriter(t, store, masterCred())

	plan, err := sess.PlanImport([]app.ImportItem{item(t, "row 2", long, "b", "p")}, app.DuplicateRename)
	if err != nil {
		t.Fatalf("PlanImport: %v", err)
	}
	if got := plan.Add[0].Name().String(); got != strings.Repeat("n", 124)+" (2)" {
		t.Fatalf("name = %q (%d runes), want 124 n and \" (2)\"", got, len([]rune(got)))
	}
}

func TestImportSavesOnceAndReplaysOntoAnUnrelatedCommit(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	store.before = once(addsOther(t))
	sess := openWriter(t, store, masterCred())
	plan, err := sess.PlanImport([]app.ImportItem{
		item(t, "row 2", "a", "u", "p"), item(t, "row 3", "b", "u", "p"),
	}, app.DuplicateRename)
	if err != nil {
		t.Fatal(err)
	}

	if err := sess.Import(t.Context(), plan); err != nil {
		t.Fatalf("Import: %v", err)
	}

	for _, n := range []string{"a", "b", "other", "github"} {
		if _, err := store.stored.Get(mustName(t, n)); err != nil {
			t.Fatalf("%s missing after the import: %v", n, err)
		}
	}
	if store.saves != 2 {
		t.Fatalf("saves = %d, want 2 (one conflict, one replay)", store.saves)
	}
}

func TestImportOfANameSomeoneTookMeanwhileIsAConflict(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	store.before = once(func(v *domain.Vault) {
		if err := v.Add(entryNamed(t, "b", "theirs")); err != nil {
			t.Fatal(err)
		}
	})
	sess := openWriter(t, store, masterCred())
	plan, err := sess.PlanImport([]app.ImportItem{item(t, "row 2", "a", "u", "p"), item(t, "row 3", "b", "u", "p")}, app.DuplicateRename)
	if err != nil {
		t.Fatal(err)
	}

	if err := sess.Import(t.Context(), plan); !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Import = %v, want ErrVaultChanged", err)
	}
	if _, err := store.stored.Get(mustName(t, "a")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("part of the import was saved")
	}
}

func TestPlanImportFindsARenamedCopyFromAnEarlierImport(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	carol := item(t, "row 2", "github", "carol", "pw2")
	first := openWriter(t, store, masterCred())
	plan, err := first.PlanImport([]app.ImportItem{carol}, app.DuplicateRename)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Import(t.Context(), plan); err != nil {
		t.Fatal(err)
	}

	again, err := openWriter(t, store, masterCred()).PlanImport([]app.ImportItem{carol}, app.DuplicateRename)
	if err != nil {
		t.Fatal(err)
	}

	if len(again.Add) != 0 || names(again.Present) != "github" {
		t.Fatalf("add %d, present %q; want carol's row recognised in \"github (2)\"", len(again.Add), names(again.Present))
	}
}

// A row that matches a stored entry in everything but a secret is a changed
// credential, not a copy: calling it Present would drop the new password.
func TestPlanImportTreatsAChangedSecretAsADifferentEntry(t *testing.T) {
	t.Parallel()

	withNotes := func(t *testing.T, it app.ImportItem, notes string) app.ImportItem {
		it.Draft.Notes = secretOf(t, domain.FieldNotes, notes)
		return it
	}
	tests := []struct {
		name   string
		stored func(t *testing.T) domain.Entry
		row    func(t *testing.T) app.ImportItem
	}{
		{
			name:   "another password",
			stored: func(t *testing.T) domain.Entry { return entryNamed(t, "github", "alice") }, // pw-github
			row:    func(t *testing.T) app.ImportItem { return item(t, "row 2", "github", "alice", "pw-rotated") },
		},
		{
			name:   "other notes",
			stored: func(t *testing.T) domain.Entry { return entryWithNotes(t, "github", "alice", "old notes") },
			row: func(t *testing.T) app.ImportItem {
				return withNotes(t, item(t, "row 2", "github", "alice", "pw-github"), "new notes")
			},
		},
		{
			name:   "notes where the stored entry has none",
			stored: func(t *testing.T) domain.Entry { return entryNamed(t, "github", "alice") },
			row: func(t *testing.T) app.ImportItem {
				return withNotes(t, item(t, "row 2", "github", "alice", "pw-github"), "added")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &writerStore{stored: domain.NewVault()}
			if err := store.stored.Add(tt.stored(t)); err != nil {
				t.Fatal(err)
			}

			renamed, err := openWriter(t, store, masterCred()).PlanImport([]app.ImportItem{tt.row(t)}, app.DuplicateRename)
			if err != nil {
				t.Fatalf("PlanImport rename: %v", err)
			}
			if len(renamed.Present) != 0 || len(renamed.Add) != 1 || renamed.Add[0].Name().String() != "github (2)" {
				t.Fatalf("rename: add %d, present %q; want the row added as \"github (2)\"", len(renamed.Add), names(renamed.Present))
			}

			skipped, err := openWriter(t, store, masterCred()).PlanImport([]app.ImportItem{tt.row(t)}, app.DuplicateSkip)
			if err != nil {
				t.Fatalf("PlanImport skip: %v", err)
			}
			if names(skipped.Skipped) != "github" || len(skipped.Present) != 0 {
				t.Fatalf("skip: skipped %q, present %q; want the row reported as skipped", names(skipped.Skipped), names(skipped.Present))
			}
		})
	}
}

func entryWithNotes(t *testing.T, name, username, notes string) domain.Entry {
	t.Helper()
	f := entryNamed(t, name, username).Fields()
	f.Notes = sealedFor(t, f.ID, domain.FieldNotes, notes)
	e, err := domain.NewEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
