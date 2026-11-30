package app

import (
	"context"
	"fmt"
	"strconv"

	"save_pwd/internal/domain"
)

// DuplicatePolicy says what PlanImport does with an item whose name is taken
// by a different entry, stored or earlier in the same import.
type DuplicatePolicy int

const (
	// DuplicateRename adds it as "name (2)", "name (3)", and so on.
	DuplicateRename DuplicatePolicy = iota
	// DuplicateSkip leaves it out.
	DuplicateSkip
	// DuplicateFail refuses the whole import.
	DuplicateFail
)

// ImportItem is one entry to import. Origin, such as "row 7", names it in
// errors.
type ImportItem struct {
	Draft  EntryDraft
	Origin string
}

// Renaming is an imported entry added under another name.
type Renaming struct{ From, To domain.Name }

// ImportPlan is what Import will save: Add, stamped now. The other fields
// only report: Present are items identical to a stored entry (so importing
// the same file twice adds nothing), Skipped those DuplicateSkip left out.
type ImportPlan struct {
	Add     []domain.Entry
	Renamed []Renaming
	Present []domain.Name
	Skipped []domain.Name
}

// PlanImport decides, without saving, what importing items does; the items'
// secrets stay the caller's to wipe. An item
// whose name is free is added. One identical to the entry of that name (same
// kind, username, password, URL, notes and expiry) is Present. Any other
// name clash follows p. An item the domain rejects is domain.ErrInvalid, and
// under DuplicateFail a clash is domain.ErrDuplicate, both prefixed with the
// item's Origin.
func (s *Session) PlanImport(items []ImportItem, p DuplicatePolicy) (ImportPlan, error) {
	taken := map[string]domain.Entry{}
	for _, e := range s.vault.Entries() {
		taken[e.Name().Key()] = e
	}
	var plan ImportPlan
	for _, it := range items {
		d := it.Draft
		e, err := s.newEntry(d)
		if err != nil {
			return ImportPlan{}, fmt.Errorf("%s: %w", it.Origin, err)
		}
		existing, clash := taken[d.Name.Key()]
		same := false
		if clash {
			if same, err = s.sameContent(existing, d); err != nil {
				return ImportPlan{}, fmt.Errorf("%s: %w", it.Origin, err)
			}
		}
		switch {
		case !clash:
		case same:
			plan.Present = append(plan.Present, d.Name)
			continue
		case p == DuplicateSkip:
			plan.Skipped = append(plan.Skipped, d.Name)
			continue
		case p == DuplicateFail:
			return ImportPlan{}, fmt.Errorf("%s: entry %q already exists: %w", it.Origin, d.Name.String(), domain.ErrDuplicate)
		default:
			free, copied, err := s.freeName(d, taken)
			if err != nil {
				return ImportPlan{}, fmt.Errorf("%s: %w", it.Origin, err)
			}
			if copied {
				// An earlier import already added it under a suffixed name.
				plan.Present = append(plan.Present, d.Name)
				continue
			}
			f := e.Fields()
			f.Name = free
			if e, err = domain.NewEntry(f); err != nil {
				return ImportPlan{}, fmt.Errorf("%s: %w", it.Origin, err)
			}
			plan.Renamed = append(plan.Renamed, Renaming{From: d.Name, To: free})
		}
		taken[e.Name().Key()] = e
		plan.Add = append(plan.Add, e)
	}
	return plan, nil
}

// Import adds plan's entries and saves once. A concurrent commit is replayed
// only while none of their names was taken meanwhile.
func (s *Session) Import(ctx context.Context, plan ImportPlan) error {
	if len(plan.Add) == 0 {
		return nil
	}
	targets := make([]domain.Name, len(plan.Add))
	for i, e := range plan.Add {
		targets[i] = e.Name()
	}
	return s.commit(ctx, targets, func(v *domain.Vault) error {
		for _, e := range plan.Add {
			if err := v.Add(e); err != nil {
				return fmt.Errorf("import entry %q: %w", e.Name().String(), err)
			}
		}
		return nil
	})
}

// sameContent reports whether e stores the credential d describes, ignoring
// the name's case and the times. It opens e's secrets only when everything
// else matches, and wipes them before returning.
func (s *Session) sameContent(e domain.Entry, d EntryDraft) (bool, error) {
	if e.Kind() != d.Kind || e.Username() != d.Username || e.URL() != d.URL ||
		e.ExpiresOn().String() != d.ExpiresOn.String() || e.HasNotes() == d.Notes.IsZero() {
		return false, nil
	}
	for _, f := range []struct {
		field domain.SecretField
		plain domain.Secret
	}{{domain.FieldPassword, d.Password}, {domain.FieldNotes, d.Notes}} {
		stored, err := s.Reveal(e, f.field)
		if err != nil {
			return false, err
		}
		equal := stored.Equal(f.plain)
		stored.Wipe()
		if !equal {
			return false, nil
		}
	}
	return true, nil
}

// freeName is n with the first " (k)", k >= 2, that no taken entry uses,
// shortening n so the result stays a valid name. It reports copied when a
// suffixed name on the way already holds the entry d describes, so importing
// the same file again adds nothing.
func (s *Session) freeName(d EntryDraft, taken map[string]domain.Entry) (free domain.Name, copied bool, err error) {
	base := []rune(d.Name.String())
	for k := 2; ; k++ {
		suffix := " (" + strconv.Itoa(k) + ")"
		keep := min(len(base), domain.MaxNameRunes-len(suffix))
		candidate, err := domain.NewName(string(base[:keep]) + suffix)
		if err != nil {
			return domain.Name{}, false, err
		}
		other, used := taken[candidate.Key()]
		if !used {
			return candidate, false, nil
		}
		same, err := s.sameContent(other, d)
		if err != nil {
			return domain.Name{}, false, err
		}
		if same {
			return candidate, true, nil
		}
	}
}
