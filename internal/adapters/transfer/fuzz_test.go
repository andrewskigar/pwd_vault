package transfer_test

import (
	"bytes"
	"testing"

	"save_pwd/internal/adapters/transfer"
)

// FuzzReadCSV feeds arbitrary files to the importer. It must never panic,
// every record it returns has a password and a name, and whatever it reads
// survives save_pwd's own export and import unchanged.
func FuzzReadCSV(f *testing.F) {
	f.Add([]byte("name,url,username,password,note\nGitHub,https://github.com,alice,pw,n\n"))
	f.Add([]byte("url,username,password\nhttps://www.x.org,,pw\n,,\n"))
	f.Add([]byte("\xef\xbb\xbftype,name,login_password,login_totp\nnote,a,,\nlogin,b,p,JBSW\n"))
	f.Add([]byte("name,password\n\"multi\nline\",\"q\"\"uote\"\n"))
	f.Add([]byte("password\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		recs, _, err := transfer.ReadCSV(bytes.NewReader(data))
		if err != nil {
			return
		}
		for _, r := range recs {
			if r.Password == "" || r.Name == "" || r.Kind == "" {
				t.Fatalf("record %+v lacks a password, name or kind", r)
			}
		}
		var buf bytes.Buffer
		if err := transfer.WriteCSV(&buf, recs); err != nil {
			t.Fatalf("WriteCSV: %v", err)
		}
		again, _, err := transfer.ReadCSV(&buf)
		if err != nil {
			t.Fatalf("re-reading the export: %v", err)
		}
		if len(again) != len(recs) {
			t.Fatalf("export round trip kept %d of %d records", len(again), len(recs))
		}
		for i := range recs {
			a, b := recs[i], again[i]
			a.Row, b.Row = 0, 0
			if a != b {
				t.Fatalf("record %d changed in the round trip:\n %+v\n %+v", i, a, b)
			}
		}
	})
}
