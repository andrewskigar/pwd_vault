package domain_test

import (
	"testing"
	"time"

	"save_pwd/internal/domain"
)

func mustDate(t *testing.T, s string) domain.Date {
	t.Helper()
	d, err := domain.ParseDate(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDateOfIsTheDayInTheTimesOwnLocation(t *testing.T) {
	t.Parallel()

	// 23:30 on the 31st in UTC-5 is already the 1st in UTC.
	late := time.Date(2027, 1, 31, 23, 30, 0, 0, time.FixedZone("UTC-5", -5*3600))
	if got := domain.DateOf(late); got != mustDate(t, "2027-01-31") {
		t.Fatalf("DateOf(%v) = %s, want 2027-01-31", late, got)
	}
	if got := domain.DateOf(late.UTC()); got != mustDate(t, "2027-02-01") {
		t.Fatalf("DateOf(%v) = %s, want 2027-02-01", late.UTC(), got)
	}
}

func TestDateOrderAndArithmetic(t *testing.T) {
	t.Parallel()

	jan31 := mustDate(t, "2027-01-31")
	if got := jan31.AddDays(1); got != mustDate(t, "2027-02-01") {
		t.Fatalf("AddDays(1) = %s, want 2027-02-01", got)
	}
	if got := jan31.AddDays(-31); got != mustDate(t, "2026-12-31") {
		t.Fatalf("AddDays(-31) = %s, want 2026-12-31", got)
	}
	if !jan31.Before(jan31.AddDays(1)) || jan31.Before(jan31) || jan31.AddDays(1).Before(jan31) {
		t.Fatal("Before does not order days strictly")
	}
}

func TestExpiredByCountsTheExpiryDayAsStillValid(t *testing.T) {
	t.Parallel()

	f := validFields(t)
	f.ExpiresOn = mustDate(t, "2027-01-31")
	e, err := domain.NewEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	for day, want := range map[string]bool{"2027-01-30": false, "2027-01-31": false, "2027-02-01": true} {
		if got := e.ExpiredBy(mustDate(t, day)); got != want {
			t.Errorf("ExpiredBy(%s) = %v, want %v", day, got, want)
		}
	}

	never, err := domain.NewEntry(validFields(t))
	if err != nil {
		t.Fatal(err)
	}
	if never.ExpiredBy(mustDate(t, "9999-12-31")) {
		t.Fatal("an entry without an expiry date expired")
	}
}

func TestDaysUntilIsExactAcrossYearsAndDirections(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		from, to string
		want     int
	}{
		{"2027-01-31", "2027-01-31", 0},
		{"2027-01-31", "2027-02-01", 1},
		{"2027-02-01", "2027-01-31", -1},
		{"2028-02-28", "2028-03-01", 2}, // a leap day between
		{"2026-11-20", "2027-01-31", 72},
		{"2026-01-01", "9999-12-31", 2912442}, // counted year by year
	} {
		if got := mustDate(t, tt.from).DaysUntil(mustDate(t, tt.to)); got != tt.want {
			t.Errorf("%s.DaysUntil(%s) = %d, want %d", tt.from, tt.to, got, tt.want)
		}
	}
}
