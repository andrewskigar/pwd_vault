package app

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf8"

	"save_pwd/internal/domain"
)

// ShortPasswordBelow is the length, in characters, under which Audit calls a
// password short: the length generate and init already flag as weak.
const ShortPasswordBelow = 12

// AuditReport is what Audit found. Names are in List order (by name,
// ignoring case).
type AuditReport struct {
	// Checked is how many passwords were compared: those of site and other
	// entries. Cards hold PINs and notes hold text, so they are skipped.
	Checked int
	// Reused groups the checked entries that share one password; each group
	// has two names or more, and groups are ordered by their first name.
	Reused [][]domain.Name
	// Short are the checked entries whose password has fewer than
	// ShortPasswordBelow characters.
	Short []domain.Name
	// Expired are the entries of any kind whose expiry day is past.
	Expired []domain.Entry
}

// Clean reports whether Audit found nothing.
func (r AuditReport) Clean() bool {
	return len(r.Reused) == 0 && len(r.Short) == 0 && len(r.Expired) == 0
}

// audited reports whether Audit compares e's password.
func audited(e domain.Entry) bool {
	return e.Kind() == domain.KindSite || e.Kind() == domain.KindOther
}

// Audit checks the vault offline for reused and short passwords and expired
// entries, as of the session clock's local day. It reveals every checked
// password at once, into buffers it wipes before it returns, and never
// returns or prints one; nothing leaves the process.
func (s *Session) Audit() (AuditReport, error) {
	today := domain.DateOf(s.now())
	var r AuditReport
	type revealed struct {
		name domain.Name
		pw   domain.Secret
	}
	var all []revealed
	defer func() {
		for _, o := range all {
			o.pw.Wipe()
		}
	}()
	for _, e := range s.vault.Entries() {
		if e.ExpiredBy(today) {
			r.Expired = append(r.Expired, e)
		}
		if !audited(e) {
			continue
		}
		pw, err := s.Reveal(e, domain.FieldPassword)
		if err != nil {
			return AuditReport{}, err
		}
		all = append(all, revealed{name: e.Name(), pw: pw})
		if utf8.RuneCount(pw.Bytes()) < ShortPasswordBelow {
			r.Short = append(r.Short, e.Name())
		}
	}
	r.Checked = len(all)

	// Sorted by password, equal passwords sit side by side; the sort is
	// stable, so each run keeps List order.
	byPassword := slices.Clone(all)
	defer clear(byPassword)
	slices.SortStableFunc(byPassword, func(a, b revealed) int { return bytes.Compare(a.pw.Bytes(), b.pw.Bytes()) })
	for i := 0; i < len(byPassword); {
		j := i + 1
		for j < len(byPassword) && bytes.Equal(byPassword[i].pw.Bytes(), byPassword[j].pw.Bytes()) {
			j++
		}
		if j-i > 1 {
			group := make([]domain.Name, 0, j-i)
			for _, o := range byPassword[i:j] {
				group = append(group, o.name)
			}
			r.Reused = append(r.Reused, group)
		}
		i = j
	}
	slices.SortFunc(r.Reused, func(a, b []domain.Name) int { return strings.Compare(a[0].Key(), b[0].Key()) })
	return r, nil
}
