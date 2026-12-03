package cli

import (
	"bytes"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"save_pwd/internal/domain"
)

// PrettyOutput reports whether get and list may style their output for a
// person: stdout is a terminal that understands colour, NO_COLOR is unset or
// empty (https://no-color.org) and TERM is not "dumb". Anything else (a pipe,
// a file, a script) gets the plain, stable format.
func PrettyOutput(stdoutIsTerminal bool, lookupEnv func(string) (string, bool)) bool {
	if !stdoutIsTerminal {
		return false
	}
	if v, ok := lookupEnv("NO_COLOR"); ok && v != "" {
		return false
	}
	if v, _ := lookupEnv("TERM"); v == "dumb" {
		return false
	}
	return true
}

// SGR codes for the styles the pretty output uses.
const (
	sgrBold      = "1"
	sgrDim       = "2"
	sgrUnderline = "4"
	sgrRed       = "31"
	sgrGreen     = "32"
	sgrYellow    = "33"
	sgrBlue      = "34"
	sgrMagenta   = "35"
	sgrCyan      = "36"
)

// soonDays is how close an expiry date must be for the pretty output to
// call it out.
const soonDays = 30

// prettyMask stands for a hidden password in the pretty block.
const prettyMask = "••••••••"

// styled wraps s in an SGR sequence.
func styled(code, s string) string {
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// kindColor gives each kind its own colour, so a column of kinds scans fast.
func kindColor(k domain.Kind) string {
	switch k {
	case domain.KindSite:
		return sgrCyan
	case domain.KindCard:
		return sgrMagenta
	case domain.KindNote:
		return sgrYellow
	}
	return sgrBlue
}

// printable replaces control characters, which stored text can carry (an
// imported file, say) and a terminal would act on, with U+FFFD. Newlines
// are kept when keepNewlines is set (notes); tabs become a space.
func printable(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && keepNewlines:
			return r
		case r == '\t':
			return ' '
		case unicode.IsControl(r):
			return utf8.RuneError
		}
		return r
	}, s)
}

// expiryNote describes how far an expiry date is from today, with the colour
// it deserves: "expired 3 days ago" (red), "last day today" and "in 12 days"
// (yellow) within soonDays, "in 59 days" (plain) beyond. The zero date has
// no note.
func expiryNote(exp, today domain.Date) (note, color string) {
	if exp.IsZero() {
		return "", ""
	}
	days := today.DaysUntil(exp)
	switch {
	case days < 0:
		return "expired " + count(-days, "day", "days") + " ago", sgrRed
	case days == 0:
		return "last day today", sgrYellow
	case days <= soonDays:
		return "in " + count(days, "day", "days"), sgrYellow
	}
	return "in " + count(days, "day", "days"), ""
}

// writePrettyTable prints the list for a person: a bold header, a rule, the
// kinds in colour, expiry dates with how far off they are, and a count. The
// columns are padded by visible width, since colour codes take no room.
func writePrettyTable(w io.Writer, entries []domain.Entry, today domain.Date) error {
	type row struct {
		cells  [5]string
		colors [5]string
	}
	header := [5]string{"NAME", "KIND", "USERNAME", "UPDATED", "EXPIRES"}
	rows := make([]row, len(entries))
	var width [5]int
	for i, h := range header {
		width[i] = utf8.RuneCountInString(h)
	}
	for i, e := range entries {
		exp := e.ExpiresOn().String()
		note, noteColor := expiryNote(e.ExpiresOn(), today)
		if note != "" {
			exp += "  " + note
		}
		r := row{
			cells: [5]string{
				e.Name().String(), string(e.Kind()), printable(e.Username(), false),
				e.UpdatedAt().UTC().Format(updatedLayout), exp,
			},
			colors: [5]string{sgrBold, kindColor(e.Kind()), "", sgrDim, noteColor},
		}
		for c, cell := range r.cells {
			width[c] = max(width[c], utf8.RuneCountInString(cell))
		}
		rows[i] = r
	}

	var b strings.Builder
	line := func(cells [5]string, colors [5]string) {
		// The gap after a cell is written only before the next non-empty
		// one, so a line never ends in padding.
		pending := ""
		for c, cell := range cells {
			if cell != "" {
				b.WriteString(pending)
				pending = ""
				if colors[c] != "" {
					b.WriteString(styled(colors[c], cell))
				} else {
					b.WriteString(cell)
				}
			}
			pending += strings.Repeat(" ", width[c]-utf8.RuneCountInString(cell)+2)
		}
		b.WriteString("\n")
	}
	line(header, [5]string{sgrBold, sgrBold, sgrBold, sgrBold, sgrBold})
	var rules [5]string
	for c := range rules {
		rules[c] = strings.Repeat("─", width[c])
	}
	line(rules, [5]string{sgrDim, sgrDim, sgrDim, sgrDim, sgrDim})
	for _, r := range rows {
		line(r.cells, r.colors)
	}
	b.WriteString(styled(sgrDim, count(len(entries), "entry", "entries")) + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// prettyTimeLayout is how the pretty block shows a timestamp: to the minute,
// in UTC like the plain block.
const prettyTimeLayout = "2006-01-02 15:04 UTC"

// writePrettyEntry prints an entry as a card: the name in bold with its kind,
// a rule, then aligned rows with dim labels. Empty values show a dim dash,
// notes keep their line breaks under the value column, and the expiry date
// says how far off it is. Secrets are written from their buffers, never
// turned into strings.
func writePrettyEntry(w io.Writer, e domain.Entry, r revealed, show bool, today domain.Date, oneTime string) error {
	const labelWidth = 10
	var b bytes.Buffer
	defer func() { clear(b.Bytes()[:b.Cap()]) }()

	title := e.Name().String()
	b.WriteString(styled(sgrBold, title) + "  " + styled(kindColor(e.Kind()), string(e.Kind())) + "\n")
	b.WriteString(styled(sgrDim, strings.Repeat("─", max(utf8.RuneCountInString(title)+2+len(e.Kind()), 32))) + "\n")

	label := func(s string) {
		b.WriteString(styled(sgrDim, s) + strings.Repeat(" ", labelWidth-len(s)))
	}
	empty := styled(sgrDim, "—")
	text := func(name, value, color string) {
		label(name)
		switch {
		case value == "":
			b.WriteString(empty)
		case color != "":
			b.WriteString(styled(color, value))
		default:
			b.WriteString(value)
		}
		b.WriteString("\n")
	}

	text("Username", printable(e.Username(), false), "")
	label("Password")
	if show {
		writePrintableSecret(&b, r.password.Bytes(), false, 0)
	} else {
		b.WriteString(styled(sgrDim, prettyMask))
	}
	b.WriteString("\n")
	if oneTime != "" {
		label("One-time")
		b.WriteString(oneTime + "\n")
	}
	text("URL", printable(e.URL(), false), sgrUnderline)
	label("Notes")
	if r.notes.IsZero() {
		b.WriteString(empty)
	} else {
		writePrintableSecret(&b, r.notes.Bytes(), true, labelWidth)
	}
	b.WriteString("\n")
	text("Created", e.CreatedAt().UTC().Format(prettyTimeLayout), sgrDim)
	text("Updated", e.UpdatedAt().UTC().Format(prettyTimeLayout), sgrDim)
	exp := e.ExpiresOn().String()
	if note, color := expiryNote(e.ExpiresOn(), today); note != "" {
		if color == "" {
			color = sgrGreen
		}
		exp += "  " + styled(color, note)
	}
	text("Expires", exp, "")
	_, err := w.Write(b.Bytes())
	return err
}

// writePrintableSecret appends secret to b rune by rune, never as a string:
// control characters become U+FFFD, a tab a space, and with keepNewlines each
// line after the first is indented by indent spaces to stay in its column.
func writePrintableSecret(b *bytes.Buffer, secret []byte, keepNewlines bool, indent int) {
	for len(secret) > 0 {
		r, size := utf8.DecodeRune(secret)
		secret = secret[size:]
		switch {
		case r == '\n' && keepNewlines:
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(" ", indent))
		case r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			b.WriteRune(utf8.RuneError)
		default:
			b.WriteRune(r)
		}
	}
}

// today is the clock's local day, which expiry dates are measured against.
func today(d Deps) domain.Date { return domain.DateOf(d.Clock()) }

// StdoutIsPretty is PrettyOutput for the process's real stdout: a terminal
// (golang.org/x/term), with colour codes turned on where the console needs
// it (Windows).
func StdoutIsPretty(stdout *os.File, lookupEnv func(string) (string, bool)) bool {
	return PrettyOutput(term.IsTerminal(int(stdout.Fd())) && enableANSI(stdout), lookupEnv)
}

// count is n with its noun: "1 day", "3 days".
func count(n int, one, many string) string {
	return strconv.Itoa(n) + " " + plural(n, one, many)
}

// prettyOneTime is the card's One-time row: the current code, split in two
// halves for reading, and how long it stays valid; "" when the notes hold no
// usable TOTP secret (get --field totp reports why).
func prettyOneTime(notes []byte, now time.Time) string {
	code, left, err := totpCode(notes, now)
	if err != nil {
		return ""
	}
	half := len(code) / 2
	return styled(sgrBold, code[:half]+" "+code[half:]) + "  " +
		styled(sgrDim, shortDuration(left.Round(time.Second))+" left")
}
