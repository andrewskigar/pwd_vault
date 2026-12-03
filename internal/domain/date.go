package domain

import (
	"fmt"
	"time"
)

const dateLayout = "2006-01-02"

// Date is a civil date such as an expiry day. The zero Date means "no date".
type Date struct{ t time.Time }

// ParseDate parses YYYY-MM-DD; the empty string is the zero Date.
func ParseDate(s string) (Date, error) {
	if s == "" {
		return Date{}, nil
	}
	t, err := time.Parse(dateLayout, s)
	// The round trip rejects forms time.Parse tolerates but users should not
	// rely on, so a stored date always prints back exactly as entered.
	if err != nil || t.Format(dateLayout) != s {
		return Date{}, fmt.Errorf("date must be a real day written YYYY-MM-DD: %w", ErrInvalid)
	}
	return Date{t: t}, nil
}

// String returns YYYY-MM-DD, or "" for the zero Date.
func (d Date) String() string {
	if d.IsZero() {
		return ""
	}
	return d.t.Format(dateLayout)
}

// IsZero reports whether d is "no date".
func (d Date) IsZero() bool { return d.t.IsZero() }

// DateOf returns the civil date of t in t's own location, so a local time
// gives the local day.
func DateOf(t time.Time) Date {
	y, m, d := t.Date()
	return Date{t: time.Date(y, m, d, 0, 0, 0, 0, time.UTC)}
}

// Before reports whether d is an earlier day than o. The zero Date is before
// every other.
func (d Date) Before(o Date) bool { return d.t.Before(o.t) }

// AddDays returns the day n days after d (before it when n is negative).
func (d Date) AddDays(n int) Date { return Date{t: d.t.AddDate(0, 0, n)} }

// DaysUntil counts the days from d to o: negative when o is earlier. Both
// are UTC midnights, so the count is exact for any two dates.
func (d Date) DaysUntil(o Date) int {
	const day = 24 * 60 * 60
	return int(o.t.Unix()/day - d.t.Unix()/day)
}
