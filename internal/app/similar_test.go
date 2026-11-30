package app_test

import (
	"strings"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func sessionWith(t *testing.T, names ...string) *app.Session {
	t.Helper()
	store := &writerStore{stored: domain.NewVault()}
	for _, n := range names {
		if err := store.stored.Add(entryNamed(t, n, "u")); err != nil {
			t.Fatal(err)
		}
	}
	return openWriter(t, store, masterCred())
}

func names(ns []domain.Name) string {
	s := make([]string, len(ns))
	for i, n := range ns {
		s[i] = n.String()
	}
	return strings.Join(s, ",")
}

func TestSimilarSuggestsNamesForATypo(t *testing.T) {
	t.Parallel()

	sess := sessionWith(t, "github", "GitLab", "gmail", "bank of example", "work github", "aws")
	tests := []struct {
		query string
		want  string
	}{
		{query: "githb", want: "github,GitLab"},           // one edit, then two
		{query: "GITHUB-X", want: "github"},               // within two edits, any case
		{query: "hub", want: "github,work github"},        // a part of the name
		{query: "bank", want: "bank of example"},          // a prefix
		{query: "gitlba", want: "GitLab"},                 // a swap counts as two edits
		{query: "zzzzzzzz", want: ""},                     // nothing close
		{query: "aw", want: "aws"},                        // short names: one edit
		{query: "git", want: "github,GitLab,work github"}, // capped at three, closest first
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			if got := names(sess.Similar(mustName(t, tt.query), 3)); got != tt.want {
				t.Fatalf("Similar(%q) = %q, want %q", tt.query, got, tt.want)
			}
		})
	}
}

func TestListQueryMatchesNameUsernameOrURLIgnoringCase(t *testing.T) {
	t.Parallel()

	store := &writerStore{stored: domain.NewVault()}
	add := func(name, user, url, notes string) {
		id := domain.NewEntryID()
		e, err := domain.NewEntry(domain.EntryFields{
			ID: id, Name: mustName(t, name), Kind: domain.KindSite, Username: user,
			Password: sealedFor(t, id, domain.FieldPassword, "pw"), URL: url,
			Notes: sealedFor(t, id, domain.FieldNotes, notes), CreatedAt: stamp, UpdatedAt: stamp,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.stored.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	add("GitHub", "alice", "https://github.com", "")
	add("mail", "ALICE@example.com", "https://mail.example.com", "")
	add("bank", "bob", "https://bank.example", "alice's PIN hint")
	sess := openWriter(t, store, masterCred())

	tests := []struct {
		query string
		want  string
	}{
		{query: "git", want: "GitHub"},
		{query: "alice", want: "GitHub,mail"}, // notes are never searched
		{query: "EXAMPLE", want: "bank,mail"},
		{query: "", want: "bank,GitHub,mail"},
		{query: "nothing", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			var got []domain.Name
			for _, e := range sess.List(app.ListFilter{Query: tt.query}) {
				got = append(got, e.Name())
			}
			if names(got) != tt.want {
				t.Fatalf("List(%q) = %q, want %q", tt.query, names(got), tt.want)
			}
		})
	}
}

func TestListQueryFoldsLikeNames(t *testing.T) {
	t.Parallel()

	sess := sessionWith(t, "strasse")
	if got := len(sess.List(app.ListFilter{Query: "Straße"})); got != 1 {
		t.Fatalf("List(Straße) found %d, want the strasse entry", got)
	}
}
