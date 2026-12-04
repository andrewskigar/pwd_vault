package render

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"nook/internal/adapters/cli/totp"
	"nook/internal/domain"
)

// Pretty is the view for a person at a terminal: colour, rules, aligned
// labels and how far off an expiry date is, as of Now.
type Pretty struct{ Now time.Time }

const (
	// soonDays is how close an expiry date must be to be called out.
	soonDays = 30
	// columnGap is the space between two table columns.
	columnGap = 2
	// cardLabelWidth is the column a card's values start at.
	cardLabelWidth = 10
	// cardMinRuleWidth keeps a card's rule visible under a short title.
	cardMinRuleWidth = 32
	prettyMask       = "••••••••"
	// prettyTimeLayout is a card's timestamp: to the minute, in UTC like
	// the plain block.
	prettyTimeLayout = "2006-01-02 15:04 UTC"
)

func (p Pretty) today() domain.Date { return domain.DateOf(p.Now) }

// Entry writes e as a card: the name in bold with its kind, a rule, then
// aligned rows with dim labels. Empty values show a dim dash and notes keep
// their line breaks under the value column.
func (p Pretty) Entry(w io.Writer, e domain.Entry, r Revealed, showPassword bool) error {
	var c card
	defer c.wipe()

	title, kind := e.Name().String(), string(e.Kind())
	c.WriteString(bold.paint(title) + "  " + kindStyle(e.Kind()).paint(kind) + "\n")
	ruleWidth := max(visibleWidth(title)+columnGap+len(kind), cardMinRuleWidth)
	c.WriteString(dim.paint(strings.Repeat("─", ruleWidth)) + "\n")

	c.textRow("Username", printable(e.Username()), noStyle)
	if showPassword {
		c.secretRow("Password", r.Password.Bytes())
	} else {
		c.textRow("Password", prettyMask, dim)
	}
	if code := oneTimeCode(r.Notes.Bytes(), p.Now); code != "" {
		c.textRow("One-time", code, noStyle)
	}
	c.textRow("URL", printable(e.URL()), underline)
	c.notesRow("Notes", r.Notes)
	c.textRow("Created", e.CreatedAt().UTC().Format(prettyTimeLayout), dim)
	c.textRow("Updated", e.UpdatedAt().UTC().Format(prettyTimeLayout), dim)
	c.textRow("Expires", expiryWithNote(e.ExpiresOn(), p.today()), noStyle)

	_, err := w.Write(c.Bytes())
	return err
}

// List writes a bold header, a rule, a row per entry and a count; with no
// entries it falls back to the plain notice.
func (p Pretty) List(out, notice io.Writer, entries []domain.Entry) error {
	if len(entries) == 0 {
		return Plain{}.List(out, notice, entries)
	}
	t := newTable("NAME", "KIND", "USERNAME", "UPDATED", "EXPIRES")
	for _, e := range entries {
		expiry, expiryStyle := e.ExpiresOn().String(), noStyle
		if note, s := expiryNote(e.ExpiresOn(), p.today()); note != "" {
			expiry, expiryStyle = expiry+"  "+note, s
		}
		t.addRow(
			cell{e.Name().String(), bold},
			cell{string(e.Kind()), kindStyle(e.Kind())},
			cell{printable(e.Username()), noStyle},
			cell{e.UpdatedAt().UTC().Format(dayLayout), dim},
			cell{expiry, expiryStyle},
		)
	}
	var b strings.Builder
	t.writeTo(&b)
	b.WriteString(dim.paint(Count(len(entries), "entry", "entries")) + "\n")
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

// style is an SGR parameter, the way a piece of text is painted.
type style string

const (
	noStyle   style = ""
	bold      style = "1"
	dim       style = "2"
	underline style = "4"
	red       style = "31"
	green     style = "32"
	yellow    style = "33"
	blue      style = "34"
	magenta   style = "35"
	cyan      style = "36"
)

func (s style) paint(text string) string {
	if s == noStyle {
		return text
	}
	return "\x1b[" + string(s) + "m" + text + "\x1b[0m"
}

// kindStyle gives each kind its own colour, so a column of kinds scans fast.
func kindStyle(k domain.Kind) style {
	switch k {
	case domain.KindSite:
		return cyan
	case domain.KindCard:
		return magenta
	case domain.KindNote:
		return yellow
	}
	return blue
}

// expiryNote says how far exp is from today, in the style it deserves:
// "expired 3 days ago" (red), "last day today" and "in 12 days" (yellow)
// within soonDays, "in 59 days" (no style) beyond. No date has no note.
func expiryNote(exp, today domain.Date) (string, style) {
	if exp.IsZero() {
		return "", noStyle
	}
	days := today.DaysUntil(exp)
	switch {
	case days < 0:
		return "expired " + Count(-days, "day", "days") + " ago", red
	case days == 0:
		return "last day today", yellow
	case days <= soonDays:
		return "in " + Count(days, "day", "days"), yellow
	}
	return "in " + Count(days, "day", "days"), noStyle
}

// expiryWithNote is a card's expiry: the date and its note, a distant one in
// green.
func expiryWithNote(exp, today domain.Date) string {
	note, s := expiryNote(exp, today)
	if note == "" {
		return exp.String()
	}
	if s == noStyle {
		s = green
	}
	return exp.String() + "  " + s.paint(note)
}

// oneTimeCode is the current code split in two halves for reading, with how
// long it stays valid; "" when the notes hold no usable TOTP secret (get
// --field totp reports why).
func oneTimeCode(notes []byte, now time.Time) string {
	code, left, err := totp.CodeFromNotes(notes, now)
	if err != nil {
		return ""
	}
	half := len(code) / 2
	return bold.paint(code[:half]+" "+code[half:]) + "  " +
		dim.paint(ShortDuration(left.Round(time.Second))+" left")
}

// card builds an entry card in a buffer it wipes, since it holds secrets.
type card struct{ bytes.Buffer }

func (c *card) wipe() { clear(c.Bytes()[:c.Cap()]) }

func (c *card) label(name string) {
	c.WriteString(dim.paint(name) + strings.Repeat(" ", cardLabelWidth-len(name)))
}

func (c *card) textRow(name, value string, s style) {
	c.label(name)
	if value == "" {
		c.WriteString(dim.paint("—"))
	} else {
		c.WriteString(s.paint(value))
	}
	c.WriteByte('\n')
}

func (c *card) secretRow(name string, secret []byte) {
	c.label(name)
	writePrintable(&c.Buffer, secret, replaceNewlines, 0)
	c.WriteByte('\n')
}

// notesRow keeps the notes' line breaks, each line under the value column.
func (c *card) notesRow(name string, notes domain.Secret) {
	if notes.IsZero() {
		c.textRow(name, "", noStyle)
		return
	}
	c.label(name)
	writePrintable(&c.Buffer, notes.Bytes(), keepNewlines, cardLabelWidth)
	c.WriteByte('\n')
}

// table lays out styled cells in columns padded by visible width, since
// colour codes take no room on screen.
type table struct {
	header []cell
	rows   [][]cell
	widths []int
}

type cell struct {
	text  string
	style style
}

func newTable(headings ...string) *table {
	t := &table{widths: make([]int, len(headings))}
	for _, h := range headings {
		t.header = append(t.header, cell{h, bold})
	}
	t.measure(t.header)
	return t
}

func (t *table) addRow(cells ...cell) {
	t.measure(cells)
	t.rows = append(t.rows, cells)
}

func (t *table) measure(cells []cell) {
	for i, c := range cells {
		t.widths[i] = max(t.widths[i], visibleWidth(c.text))
	}
}

// writeTo writes the header, a dim rule under each column, then the rows.
func (t *table) writeTo(b *strings.Builder) {
	rule := make([]cell, len(t.widths))
	for i, w := range t.widths {
		rule[i] = cell{strings.Repeat("─", w), dim}
	}
	t.writeLine(b, t.header)
	t.writeLine(b, rule)
	for _, row := range t.rows {
		t.writeLine(b, row)
	}
}

// writeLine pads a cell only once a non-empty cell follows it, so a line
// never ends in spaces.
func (t *table) writeLine(b *strings.Builder, cells []cell) {
	padding := 0
	for i, c := range cells {
		if c.text != "" {
			b.WriteString(strings.Repeat(" ", padding))
			b.WriteString(c.style.paint(c.text))
			padding = 0
		}
		padding += t.widths[i] - visibleWidth(c.text) + columnGap
	}
	b.WriteString("\n")
}

func visibleWidth(s string) int { return utf8.RuneCountInString(s) }

// printable replaces control characters, which stored text can carry (an
// imported file, say) and a terminal would act on, with U+FFFD; a tab
// becomes a space.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case unicode.IsControl(r):
			return utf8.RuneError
		}
		return r
	}, s)
}

// newlinePolicy says whether writePrintable keeps a secret's line breaks.
type newlinePolicy bool

const (
	replaceNewlines newlinePolicy = false
	keepNewlines    newlinePolicy = true
)

// writePrintable is printable for a secret, appended to b rune by rune and
// never turned into a string. Kept newlines indent the next line by indent
// spaces, to stay in its column.
func writePrintable(b *bytes.Buffer, secret []byte, newlines newlinePolicy, indent int) {
	for len(secret) > 0 {
		r, size := utf8.DecodeRune(secret)
		secret = secret[size:]
		switch {
		case r == '\n' && newlines == keepNewlines:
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
