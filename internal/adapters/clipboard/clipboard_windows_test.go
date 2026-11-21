package clipboard

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// errStillOpen stands in for the error OpenClipboard reports while another
// application holds the clipboard.
var errStillOpen = errors.New("access is denied")

// countingOpen returns an open step that fails the first failures calls and
// succeeds afterwards, and a pointer to the number of calls made.
func countingOpen(failures int) (func() error, *int) {
	calls := 0
	return func() error {
		calls++
		if calls <= failures {
			return errStillOpen
		}
		return nil
	}, &calls
}

func TestOpenWithRetrySucceedsOnceTheClipboardIsFree(t *testing.T) {
	open, calls := countingOpen(2)

	err := openWithRetry(t.Context(), open, 10, time.Millisecond)

	if err != nil {
		t.Fatalf("openWithRetry = %v, want nil", err)
	}
	if *calls != 3 {
		t.Fatalf("open called %d times, want 3", *calls)
	}
}

func TestOpenWithRetryReportsABusyClipboardAfterEveryAttempt(t *testing.T) {
	const attempts = 4
	open, calls := countingOpen(attempts + 100)

	err := openWithRetry(t.Context(), open, attempts, time.Millisecond)

	if err == nil || !strings.Contains(err.Error(), "clipboard is busy") {
		t.Fatalf("openWithRetry = %v, want an error saying the clipboard is busy", err)
	}
	if *calls != attempts {
		t.Fatalf("open called %d times, want %d", *calls, attempts)
	}
}

func TestOpenWithRetryStopsWhenTheContextIsCancelled(t *testing.T) {
	// An hour between attempts: the test only finishes if cancellation
	// interrupts the wait instead of sitting it out.
	const delay = time.Hour

	t.Run("already cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		open, calls := countingOpen(100)

		err := openWithRetry(ctx, open, 10, delay)

		if !errors.Is(err, context.Canceled) || err != ctx.Err() {
			t.Fatalf("openWithRetry = %v, want ctx.Err() (%v)", err, ctx.Err())
		}
		if *calls != 0 {
			t.Fatalf("open called %d times on a cancelled context, want 0", *calls)
		}
	})

	t.Run("cancelled while waiting to retry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		open := func() error {
			calls++
			cancel()
			return errStillOpen
		}

		err := openWithRetry(ctx, open, 10, delay)

		if !errors.Is(err, context.Canceled) || err != ctx.Err() {
			t.Fatalf("openWithRetry = %v, want ctx.Err() (%v)", err, ctx.Err())
		}
		if calls != 1 {
			t.Fatalf("open called %d times, want 1", calls)
		}
	})
}

// The test below writes to the real system clipboard, so it only runs when
// SAVE_PWD_TEST_CLIPBOARD=1. It checks the formats through its own Win32
// calls rather than the adapter's, so the adapter cannot vouch for itself.

const cfUnicodeTextForTest = 13

func requireRealClipboard(t *testing.T) {
	t.Helper()
	if os.Getenv("SAVE_PWD_TEST_CLIPBOARD") != "1" {
		t.Skip("set SAVE_PWD_TEST_CLIPBOARD=1 to run against the real clipboard")
	}
}

type formatProbe struct {
	register  *windows.LazyProc
	available *windows.LazyProc
}

func newFormatProbe() formatProbe {
	user32 := windows.NewLazySystemDLL("user32.dll")
	return formatProbe{
		register:  user32.NewProc("RegisterClipboardFormatW"),
		available: user32.NewProc("IsClipboardFormatAvailable"),
	}
}

func (p formatProbe) registered(t *testing.T, name string) uintptr {
	t.Helper()
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatalf("format name %q: %v", name, err)
	}
	format, _, callErr := p.register.Call(uintptr(unsafe.Pointer(ptr)))
	if format == 0 {
		t.Fatalf("RegisterClipboardFormatW(%q): %v", name, callErr)
	}
	return format
}

func (p formatProbe) isAvailable(format uintptr) bool {
	r, _, _ := p.available.Call(format)
	return r != 0
}

// restoreClipboardText puts the developer's text back after the test, or
// clears the clipboard if it did not hold text.
func restoreClipboardText(t *testing.T, s *System) {
	t.Helper()
	previous, err := s.Get(t.Context())
	if err != nil {
		t.Fatalf("Get before the test: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Set(context.Background(), previous); err != nil {
			t.Errorf("restore the clipboard: %v", err)
		}
	})
}

func TestSystemOnTheRealClipboard(t *testing.T) {
	requireRealClipboard(t)
	ctx := t.Context()
	s := New(func(string) (string, bool) { return "", false })
	restoreClipboardText(t, s)
	probe := newFormatProbe()
	const want = "pässwörd-€-日本"

	if err := s.Set(ctx, want); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get(ctx)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != want {
		t.Fatalf("Get = %q, want %q", got, want)
	}
	for _, name := range []string{
		"ExcludeClipboardContentFromMonitorProcessing",
		"CanIncludeInClipboardHistory",
		"CanUploadToCloudClipboard",
	} {
		if !probe.isAvailable(probe.registered(t, name)) {
			t.Errorf("format %s is not on the clipboard", name)
		}
	}

	const withNUL = "a\x00b"
	err = s.Set(ctx, withNUL)
	if err == nil {
		t.Fatal("Set with a NUL byte succeeded, want an error")
	}
	if strings.Contains(err.Error(), withNUL) {
		t.Fatalf("Set error %q contains the text", err)
	}
	if got, err := s.Get(ctx); err != nil || got != want {
		t.Fatalf("Get after the rejected Set = %q, %v; want %q, nil", got, err, want)
	}

	if err := s.Set(ctx, ""); err != nil {
		t.Fatalf("Set(\"\"): %v", err)
	}
	if got, err := s.Get(ctx); err != nil || got != "" {
		t.Fatalf("Get after clearing = %q, %v; want \"\", nil", got, err)
	}
	if probe.isAvailable(cfUnicodeTextForTest) {
		t.Fatal("CF_UNICODETEXT is still available after Set(\"\")")
	}
}
