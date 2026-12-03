package transfer_test

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"save_pwd/internal/adapters/transfer"
)

func read(t *testing.T, csv string) ([]transfer.Record, transfer.Report) {
	t.Helper()
	recs, rep, err := transfer.ReadCSV(strings.NewReader(csv))
	if err != nil {
		t.Fatalf("ReadCSV: %v", err)
	}
	return recs, rep
}

func TestReadCSVUnderstandsCommonExports(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		csv  string
		want transfer.Record
	}{
		{
			name: "Chrome and Edge",
			csv:  "name,url,username,password,note\nGitHub,https://github.com/login,alice,pw1,2FA on\n",
			want: transfer.Record{Row: 2, Name: "GitHub", Kind: "site", Username: "alice", Password: "pw1", URL: "https://github.com/login", Notes: "2FA on"},
		},
		{
			name: "Firefox, with no name column",
			csv:  "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://www.example.com\",\"bob\",\"pw2\",,\"\",\"{x}\"\n",
			want: transfer.Record{Row: 2, Name: "example.com", Kind: "site", Username: "bob", Password: "pw2", URL: "https://www.example.com"},
		},
		{
			name: "Bitwarden",
			csv:  "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,,login,Mail,n,,0,https://mail.example,me,pw3,JBSWY3DP\n",
			want: transfer.Record{Row: 2, Name: "Mail", Kind: "site", Username: "me", Password: "pw3", URL: "https://mail.example", Notes: "n\nTOTP: JBSWY3DP"},
		},
		{
			name: "KeePassXC, with a BOM",
			csv:  "\xef\xbb\xbf\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root\",\"Bank\",\"c\",\"pw4\",\"\",\"multi\nline\",\"\",\"0\",\"x\",\"y\"\n",
			want: transfer.Record{Row: 2, Name: "Bank", Kind: "site", Username: "c", Password: "pw4", Notes: "multi\nline"},
		},
		{
			name: "save_pwd's own export",
			csv:  "name,kind,username,password,url,notes,expires_on\nVisa,card,Jo,4111,,,2030-01-31\n",
			want: transfer.Record{Row: 2, Name: "Visa", Kind: "card", Username: "Jo", Password: "4111", Expires: "2030-01-31"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recs, _ := read(t, tt.csv)
			if len(recs) != 1 || !reflect.DeepEqual(recs[0], tt.want) {
				t.Fatalf("records = %+v, want [%+v]", recs, tt.want)
			}
		})
	}
}

func TestReadCSVReportsWhatItLeftOut(t *testing.T) {
	t.Parallel()

	recs, rep := read(t, "type,name,login_password,folder,login_totp\nnote,Secret note,,Work,\nlogin,A,pw,Work,otpauth://totp/x\n")

	if len(recs) != 1 || recs[0].Name != "A" {
		t.Fatalf("records = %+v, want only A", recs)
	}
	if !reflect.DeepEqual(rep.NoPassword, []int{2}) {
		t.Fatalf("NoPassword = %v, want [2]", rep.NoPassword)
	}
	if !reflect.DeepEqual(rep.Ignored, []string{"folder"}) {
		t.Fatalf("Ignored = %v, want [folder]", rep.Ignored)
	}
	if rep.TOTPInNotes != 1 {
		t.Fatalf("TOTPInNotes = %d, want 1", rep.TOTPInNotes)
	}
}

func TestReadCSVFallbackNames(t *testing.T) {
	t.Parallel()

	recs, _ := read(t, "url,username,password\nnot a url,carol,pw\n,,pw\n")
	if recs[0].Name != "carol" || recs[1].Name != "imported row 3" {
		t.Fatalf("names = %q, %q", recs[0].Name, recs[1].Name)
	}
}

func TestReadCSVRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want error
	}{
		{name: "empty file", in: "", want: transfer.ErrEmpty},
		{name: "no password column", in: "name,url\na,b\n", want: transfer.ErrNoPassword},
		{name: "too large", in: strings.Repeat("x", transfer.MaxFileSize+1), want: transfer.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := transfer.ReadCSV(strings.NewReader(tt.in)); !errors.Is(err, tt.want) {
				t.Fatalf("ReadCSV = %v, want %v", err, tt.want)
			}
		})
	}

	t.Run("a row with the wrong number of fields names its line", func(t *testing.T) {
		_, _, err := transfer.ReadCSV(strings.NewReader("name,password\na,b\nc\n"))
		if err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Fatalf("ReadCSV = %v, want a line 3 error", err)
		}
	})
}

func TestWriteCSVRoundTripsThroughReadCSV(t *testing.T) {
	t.Parallel()

	in := []transfer.Record{
		{Row: 2, Name: "a, with comma", Kind: "site", Username: "u\"q", Password: "p\nw", URL: "https://x", Notes: "line1\nline2", Expires: "2030-01-31"},
		{Row: 3, Name: "=formula", Kind: "note", Password: " spaced "},
	}
	var buf bytes.Buffer
	if err := transfer.WriteCSV(&buf, in); err != nil {
		t.Fatal(err)
	}

	out, rep := read(t, buf.String())

	if len(rep.Ignored) != 0 || len(rep.NoPassword) != 0 {
		t.Fatalf("report = %+v, want nothing left out", rep)
	}
	if len(out) != 2 {
		t.Fatalf("got %d records", len(out))
	}
	// Rows count lines, and the first record spans two (its notes and
	// password hold newlines), so compare everything else.
	for i := range in {
		out[i].Row, in[i].Row = 0, 0
		if !reflect.DeepEqual(out[i], in[i]) {
			t.Fatalf("record %d = %+v, want %+v", i, out[i], in[i])
		}
	}
}

// Exports name their kinds in words or, like Bitwarden's numeric types, in
// digits; anything else is kept as other rather than refused.
func TestReadCSVMapsKindNames(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"":            "site",
		"Login":       "site",
		"1":           "site",
		" card ":      "card",
		"3":           "card",
		"Secure Note": "note",
		"securenote":  "note",
		"2":           "note",
		"identity":    "other",
		"4":           "other",
	}
	for in, want := range tests {
		recs, _ := read(t, "type,name,password\n\""+in+"\",x,pw\n")
		if len(recs) != 1 || recs[0].Kind != want {
			t.Errorf("type %q: records = %+v, want kind %q", in, recs, want)
		}
	}
}

func TestReadCSVRefusesAMalformedHeader(t *testing.T) {
	t.Parallel()

	_, _, err := transfer.ReadCSV(strings.NewReader("name,\"pass\"word\na,b\n"))
	if err == nil || !strings.Contains(err.Error(), "read CSV header") {
		t.Fatalf("ReadCSV = %v, want a header error", err)
	}
}
