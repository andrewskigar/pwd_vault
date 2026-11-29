// Package transfer reads the CSV exports of other password managers and
// writes save_pwd's own CSV export. It works on bytes and strings only; the
// CLI turns records into entries, so every domain rule still applies.
package transfer

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// MaxFileSize caps an import file, like the vault itself.
const MaxFileSize = 64 << 20

// Record is one credential as a CSV row holds it. Row is the record's line
// in the file, counting the header as line 1. Kind is save_pwd's kind name.
type Record struct {
	Row                                        int
	Name, Kind, Username, Password, URL, Notes string
	Expires                                    string
}

// Report says what ReadCSV left out or changed, so the CLI can tell the user.
type Report struct {
	// NoPassword lists the rows skipped for an empty password, such as
	// secure notes, which save_pwd cannot store without one.
	NoPassword []int
	// Ignored lists header columns no field takes, such as folder or group.
	Ignored []string
	// TOTPInNotes counts rows whose one-time-password secret was appended to
	// the notes, since entries have no field of their own for it.
	TOTPInNotes int
}

var (
	ErrTooLarge   = fmt.Errorf("import file is larger than %d MiB", MaxFileSize>>20)
	ErrNoPassword = errors.New("the file has no password column")
	ErrEmpty      = errors.New("the file has no header row")
)

// field is a Record field a column can feed.
type field int

const (
	fieldNone field = iota
	fieldName
	fieldKind
	fieldUsername
	fieldPassword
	fieldURL
	fieldNotes
	fieldExpires
	fieldTOTP
)

// aliases maps lower-cased header names from common exports to fields:
// Chrome and Edge (name,url,username,password,note), Firefox (url,username,
// password,...), Safari (Title,URL,Username,Password,Notes,OTPAuth),
// Bitwarden (type,name,notes,login_uri,login_username,login_password,
// login_totp), KeePassXC (Title,Username,Password,URL,Notes,TOTP), 1Password
// (Title,Url,Username,Password,Notes,OTPAuth), LastPass (url,username,
// password,totp,extra,name) and save_pwd's own export.
var aliases = map[string]field{
	"name": fieldName, "title": fieldName,
	"kind": fieldKind, "type": fieldKind,
	"username": fieldUsername, "login_username": fieldUsername, "user name": fieldUsername, "login": fieldUsername, "user": fieldUsername,
	"password": fieldPassword, "login_password": fieldPassword,
	"url": fieldURL, "login_uri": fieldURL, "website": fieldURL, "web site": fieldURL, "uri": fieldURL,
	"notes": fieldNotes, "note": fieldNotes, "extra": fieldNotes, "comments": fieldNotes,
	"expires_on": fieldExpires,
	"totp":       fieldTOTP, "login_totp": fieldTOTP, "otpauth": fieldTOTP,
}

// ReadCSV parses an export: a header row naming the columns, in any order
// and case, then one row per credential. Unknown columns are reported and
// ignored; a password column is required. A row with no name takes its URL's
// host, else its username, else "imported row N".
func ReadCSV(r io.Reader) ([]Record, Report, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return nil, Report{}, err
	}
	if len(data) > MaxFileSize {
		return nil, Report{}, ErrTooLarge
	}
	// A UTF-8 byte order mark, which Windows tools often write first.
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	cr := csv.NewReader(bytes.NewReader(data))
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, Report{}, ErrEmpty
	}
	if err != nil {
		return nil, Report{}, fmt.Errorf("read CSV header: %w", err)
	}
	columns, report, err := mapColumns(header)
	if err != nil {
		return nil, Report{}, err
	}
	var records []Record
	for {
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, Report{}, fmt.Errorf("read CSV: %w", err)
		}
		line, _ := cr.FieldPos(0)
		rec, totp := toRecord(line, columns, row)
		if rec.Password == "" {
			report.NoPassword = append(report.NoPassword, line)
			continue
		}
		if totp {
			report.TOTPInNotes++
		}
		records = append(records, rec)
	}
	return records, report, nil
}

func mapColumns(header []string) ([]field, Report, error) {
	columns := make([]field, len(header))
	var report Report
	seen := map[field]bool{}
	for i, h := range header {
		f := aliases[strings.ToLower(strings.TrimSpace(h))]
		if f == fieldNone || seen[f] {
			report.Ignored = append(report.Ignored, h)
			continue
		}
		seen[f] = true
		columns[i] = f
	}
	if !seen[fieldPassword] {
		return nil, Report{}, fmt.Errorf("%w (columns: %s)", ErrNoPassword, strings.Join(header, ", "))
	}
	return columns, report, nil
}

// toRecord fills a Record from row and reports whether it moved a TOTP
// secret into the notes.
func toRecord(line int, columns []field, row []string) (Record, bool) {
	rec := Record{Row: line}
	var totp string
	for i, f := range columns {
		v := row[i]
		switch f {
		case fieldName:
			rec.Name = strings.TrimSpace(v)
		case fieldKind:
			rec.Kind = kindOf(v)
		case fieldUsername:
			rec.Username = v
		case fieldPassword:
			rec.Password = v
		case fieldURL:
			rec.URL = strings.TrimSpace(v)
		case fieldNotes:
			rec.Notes = v
		case fieldExpires:
			rec.Expires = strings.TrimSpace(v)
		case fieldTOTP:
			totp = strings.TrimSpace(v)
		}
	}
	if rec.Kind == "" {
		rec.Kind = "site"
	}
	if totp != "" {
		if rec.Notes != "" {
			rec.Notes += "\n"
		}
		rec.Notes += "TOTP: " + totp
	}
	if rec.Name == "" {
		rec.Name = fallbackName(rec, line)
	}
	return rec, totp != ""
}

// kindOf maps the type names of common exports to save_pwd's kinds.
func kindOf(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "site", "login", "1":
		return "site"
	case "card", "3":
		return "card"
	case "note", "securenote", "secure note", "2":
		return "note"
	}
	return "other"
}

func fallbackName(rec Record, line int) string {
	if u, err := url.Parse(rec.URL); err == nil && u.Hostname() != "" {
		return strings.TrimPrefix(u.Hostname(), "www.")
	}
	if strings.TrimSpace(rec.Username) != "" {
		return strings.TrimSpace(rec.Username)
	}
	return "imported row " + strconv.Itoa(line)
}

// exportHeader is the header WriteCSV writes; ReadCSV reads it back.
var exportHeader = []string{"name", "kind", "username", "password", "url", "notes", "expires_on"}

// WriteCSV writes records under exportHeader, one row each, in order.
// Values are written as stored: a spreadsheet may treat a value starting
// with =, +, - or @ as a formula, so open the file in a password manager,
// not a spreadsheet.
func WriteCSV(w io.Writer, records []Record) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(exportHeader); err != nil {
		return err
	}
	for _, r := range records {
		if err := cw.Write([]string{r.Name, r.Kind, r.Username, r.Password, r.URL, r.Notes, r.Expires}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
