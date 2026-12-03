package app_test

import (
	"slices"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// revealStore is a memStore that keeps every secret buffer Open hands out,
// so a test can check that the caller wiped them.
type revealStore struct {
	*memStore
	opened [][]byte
}

func (s *revealStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	plain, err := s.memStore.Open(id, field, sealed)
	if err == nil {
		s.opened = append(s.opened, plain.Bytes())
	}
	return plain, err
}

type auditRow struct {
	name, password string
	kind           domain.Kind
	expires        string
}

// auditSession is a session over rows, with the clock at now.
func auditSession(t *testing.T, now time.Time, rows ...auditRow) (*app.Session, *revealStore) {
	t.Helper()
	store := &revealStore{memStore: &memStore{vault: domain.NewVault()}}
	svc := app.NewService(store, func() time.Time { return now })
	add := open(t, svc)
	for _, r := range rows {
		d := draft(t, r.name)
		d.Password = secretOf(t, domain.FieldPassword, r.password)
		if r.kind != "" {
			d.Kind = r.kind
		}
		if r.expires != "" {
			exp, err := domain.ParseDate(r.expires)
			if err != nil {
				t.Fatal(err)
			}
			d.ExpiresOn = exp
		}
		if _, err := add.Add(t.Context(), d); err != nil {
			t.Fatalf("Add %s: %v", r.name, err)
		}
	}
	store.opened = nil
	return open(t, svc), store
}

func nameList(ns []domain.Name) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.String()
	}
	return out
}

func TestAuditFindsReusedShortAndExpired(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	sess, store := auditSession(t, now,
		auditRow{name: "Shop", password: "same-long-password"},
		auditRow{name: "bank", password: "same-long-password"},
		auditRow{name: "mail", password: "same-long-password", kind: domain.KindOther},
		auditRow{name: "wiki", password: "other-shared-pass"},
		auditRow{name: "forum", password: "other-shared-pass"},
		auditRow{name: "router", password: "short1"},
		auditRow{name: "unique", password: "a-password-of-its-own", expires: "2027-01-31"},
		auditRow{name: "today", password: "valid-through-today", expires: "2027-02-01"},
		// A card's PIN and a note are neither compared nor called short,
		// but their expiry still counts.
		auditRow{name: "visa", password: "1234", kind: domain.KindCard, expires: "2026-12-31"},
		auditRow{name: "visa pin copy", password: "1234", kind: domain.KindCard},
		auditRow{name: "memo", password: "same-long-password", kind: domain.KindNote},
	)

	r, err := sess.Audit()
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}

	if r.Checked != 8 {
		t.Errorf("Checked = %d, want the 8 site and other passwords", r.Checked)
	}
	var reused [][]string
	for _, g := range r.Reused {
		reused = append(reused, nameList(g))
	}
	want := [][]string{{"bank", "mail", "Shop"}, {"forum", "wiki"}}
	if !slices.EqualFunc(reused, want, slices.Equal) {
		t.Errorf("Reused = %q, want %q", reused, want)
	}
	if got := nameList(r.Short); !slices.Equal(got, []string{"router"}) {
		t.Errorf("Short = %q, want [router]", got)
	}
	var expired []string
	for _, e := range r.Expired {
		expired = append(expired, e.Name().String())
	}
	if !slices.Equal(expired, []string{"unique", "visa"}) {
		t.Errorf("Expired = %q, want [unique visa]", expired)
	}
	if r.Clean() {
		t.Error("Clean() = true for a report with findings")
	}
	if len(store.opened) != 8 {
		t.Fatalf("opened %d secrets, want only the 8 checked passwords", len(store.opened))
	}
	for i, b := range store.opened {
		for _, c := range b {
			if c != 0 {
				t.Fatalf("revealed password %d was not wiped", i)
			}
		}
	}
}

func TestAuditCountsCharactersNotBytes(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	// 11 characters in 22 bytes is short; 12 characters is not.
	sess, _ := auditSession(t, now,
		auditRow{name: "eleven", password: "ääääääääääa"},
		auditRow{name: "twelve", password: "ääääääääääab"},
	)

	r, err := sess.Audit()
	if err != nil {
		t.Fatal(err)
	}
	if got := nameList(r.Short); !slices.Equal(got, []string{"eleven"}) {
		t.Fatalf("Short = %q, want [eleven]", got)
	}
}

func TestAuditOfAHealthyVaultIsClean(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 2, 1, 23, 30, 0, 0, time.FixedZone("UTC-5", -5*3600))
	// Local day is 2027-02-01 although UTC is already the 2nd.
	sess, _ := auditSession(t, now,
		auditRow{name: "a", password: "first-long-password", expires: "2027-02-01"},
		auditRow{name: "b", password: "second-long-password"},
	)

	r, err := sess.Audit()
	if err != nil {
		t.Fatal(err)
	}
	if !r.Clean() || r.Checked != 2 {
		t.Fatalf("report = %+v, want clean with 2 checked", r)
	}
}

func TestAuditFailsOnAPasswordThatDoesNotOpen(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	sess, store := auditSession(t, now,
		auditRow{name: "a", password: "first-long-password"},
		auditRow{name: "b", password: "second-long-password"},
	)
	// Seal b's password for another entry: it no longer opens.
	b, _ := sess.Find(mustName(t, "b"))
	f := b.Fields()
	f.Password = sealedFor(t, domain.NewEntryID(), domain.FieldPassword, "second-long-password")
	forged, err := domain.NewEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.vault.Replace(forged); err != nil {
		t.Fatal(err)
	}

	if _, err := sess.Audit(); err == nil {
		t.Fatal("Audit returned no error for a password that does not open")
	}
	for i, buf := range store.opened {
		for _, c := range buf {
			if c != 0 {
				t.Fatalf("revealed password %d was not wiped after the failure", i)
			}
		}
	}
}

func TestListExpiresByKeepsEntriesDueOnOrBeforeTheDay(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	sess, _ := auditSession(t, now,
		auditRow{name: "past", password: "p1-long-password", expires: "2027-01-15"},
		auditRow{name: "on the day", password: "p2-long-password", expires: "2027-03-01"},
		auditRow{name: "after", password: "p3-long-password", expires: "2027-03-02"},
		auditRow{name: "never", password: "p4-long-password"},
		auditRow{name: "card", password: "1234", kind: domain.KindCard, expires: "2027-02-28"},
	)
	by, err := domain.ParseDate("2027-03-01")
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, e := range sess.List(app.ListFilter{ExpiresBy: by}) {
		got = append(got, e.Name().String())
	}
	if want := []string{"card", "on the day", "past"}; !slices.Equal(got, want) {
		t.Fatalf("List(ExpiresBy 2027-03-01) = %q, want %q", got, want)
	}

	got = nil
	for _, e := range sess.List(app.ListFilter{ExpiresBy: by, Kind: domain.KindSite}) {
		got = append(got, e.Name().String())
	}
	if want := []string{"on the day", "past"}; !slices.Equal(got, want) {
		t.Fatalf("with --kind site = %q, want %q", got, want)
	}
}
