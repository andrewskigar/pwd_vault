package clipboard

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// cfUnicodeText is CF_UNICODETEXT: NUL-terminated UTF-16LE text.
	cfUnicodeText = 13
	// gmemMoveable is GMEM_MOVEABLE; SetClipboardData requires a movable block.
	gmemMoveable = 0x0002

	// Another application (a clipboard manager, a remote desktop client) may
	// hold the clipboard open for a moment; give it about 200 ms.
	openAttempts = 10
	openDelay    = 20 * time.Millisecond
)

// errTextHasNUL is returned for text CF_UNICODETEXT cannot carry: a NUL
// would end the text early, so the copy would not be what the caller asked for.
var errTextHasNUL = errors.New("text contains a NUL character and cannot be put on the clipboard")

// System is the operating system clipboard as plain text, without cgo.
type System struct {
	openClipboard              *windows.LazyProc
	closeClipboard             *windows.LazyProc
	emptyClipboard             *windows.LazyProc
	getClipboardData           *windows.LazyProc
	setClipboardData           *windows.LazyProc
	isClipboardFormatAvailable *windows.LazyProc
	registerClipboardFormat    *windows.LazyProc
	globalAlloc                *windows.LazyProc
	globalFree                 *windows.LazyProc
	globalLock                 *windows.LazyProc
	globalUnlock               *windows.LazyProc
	globalSize                 *windows.LazyProc
	moveMemory                 *windows.LazyProc
}

// New returns the Windows clipboard. lookupEnv is ignored on Windows; it is
// part of the signature so callers use the same constructor on every OS.
// The DLLs are loaded on first use, so New cannot fail.
func New(lookupEnv func(key string) (string, bool)) *System {
	user32 := windows.NewLazySystemDLL("user32.dll")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	return &System{
		openClipboard:              user32.NewProc("OpenClipboard"),
		closeClipboard:             user32.NewProc("CloseClipboard"),
		emptyClipboard:             user32.NewProc("EmptyClipboard"),
		getClipboardData:           user32.NewProc("GetClipboardData"),
		setClipboardData:           user32.NewProc("SetClipboardData"),
		isClipboardFormatAvailable: user32.NewProc("IsClipboardFormatAvailable"),
		registerClipboardFormat:    user32.NewProc("RegisterClipboardFormatW"),
		globalAlloc:                kernel32.NewProc("GlobalAlloc"),
		globalFree:                 kernel32.NewProc("GlobalFree"),
		globalLock:                 kernel32.NewProc("GlobalLock"),
		globalUnlock:               kernel32.NewProc("GlobalUnlock"),
		globalSize:                 kernel32.NewProc("GlobalSize"),
		moveMemory:                 kernel32.NewProc("RtlMoveMemory"),
	}
}

// Set puts text on the clipboard as CF_UNICODETEXT, marked as excluded from
// clipboard history, cloud sync and monitors. Set with "" only empties the
// clipboard. Text containing a NUL is rejected before the clipboard is
// touched.
func (s *System) Set(ctx context.Context, text string) error {
	var utf16 []uint16
	if text != "" {
		encoded, err := windows.UTF16FromString(text)
		if err != nil {
			return errTextHasNUL
		}
		utf16 = encoded
		defer clear(utf16)
	}

	// The clipboard is opened and closed by the same thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openWithRetry(ctx, s.open, openAttempts, openDelay); err != nil {
		return err
	}
	defer s.close()

	if r, _, err := s.emptyClipboard.Call(); r == 0 {
		return fmt.Errorf("EmptyClipboard: %w", err)
	}
	if utf16 == nil {
		return nil
	}
	// The privacy formats go on first: if any of them fails, the text is
	// never placed without them.
	if err := s.setPrivacyFormats(); err != nil {
		return err
	}
	size := uintptr(len(utf16)) * unsafe.Sizeof(utf16[0])
	if err := s.setData(cfUnicodeText, unsafe.Pointer(&utf16[0]), size); err != nil {
		return fmt.Errorf("set text: %w", err)
	}
	return nil
}

// Get returns the clipboard's CF_UNICODETEXT, or "" when it holds no text.
func (s *System) Get(ctx context.Context) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openWithRetry(ctx, s.open, openAttempts, openDelay); err != nil {
		return "", err
	}
	defer s.close()

	if r, _, _ := s.isClipboardFormatAvailable.Call(cfUnicodeText); r == 0 {
		return "", nil
	}
	handle, _, err := s.getClipboardData.Call(cfUnicodeText)
	if handle == 0 {
		return "", fmt.Errorf("GetClipboardData: %w", err)
	}
	return s.readText(handle)
}

// readText copies the UTF-16 text out of a clipboard memory block. The
// block may be larger than the text, so the copy ends at the first NUL.
func (s *System) readText(handle uintptr) (string, error) {
	size, _, err := s.globalSize.Call(handle)
	if size == 0 {
		return "", fmt.Errorf("GlobalSize: %w", err)
	}
	units := size / unsafe.Sizeof(uint16(0))
	if units == 0 {
		return "", nil
	}
	buf := make([]uint16, units)
	defer clear(buf)

	src, _, err := s.globalLock.Call(handle)
	if src == 0 {
		return "", fmt.Errorf("GlobalLock: %w", err)
	}
	// RtlMoveMemory copies from the locked block without converting its
	// address to a Go pointer.
	_, _, _ = s.moveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), src, units*unsafe.Sizeof(buf[0]))
	_, _, _ = s.globalUnlock.Call(handle)
	return windows.UTF16ToString(buf), nil
}

// setPrivacyFormats places the registered formats that keep the text out of
// clipboard monitors, Win+V history and cloud clipboard sync. Windows reads
// CanIncludeInClipboardHistory and CanUploadToCloudClipboard as a DWORD where
// 0 means "no"; for the exclusion format only its presence matters.
func (s *System) setPrivacyFormats() error {
	var no uint32 // DWORD 0
	for _, name := range []string{
		"ExcludeClipboardContentFromMonitorProcessing",
		"CanIncludeInClipboardHistory",
		"CanUploadToCloudClipboard",
	} {
		format, err := s.registerFormat(name)
		if err != nil {
			return err
		}
		if err := s.setData(format, unsafe.Pointer(&no), unsafe.Sizeof(no)); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

func (s *System) registerFormat(name string) (uintptr, error) {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("format name %s: %w", name, err)
	}
	format, _, err := s.registerClipboardFormat.Call(uintptr(unsafe.Pointer(ptr)))
	if format == 0 {
		return 0, fmt.Errorf("RegisterClipboardFormatW %s: %w", name, err)
	}
	return format, nil
}

// setData copies size bytes at src into a new movable global block and
// hands it to the clipboard, which then owns it. The block is freed here
// only if the clipboard refused it.
func (s *System) setData(format uintptr, src unsafe.Pointer, size uintptr) error {
	block, _, err := s.globalAlloc.Call(gmemMoveable, size)
	if block == 0 {
		return fmt.Errorf("GlobalAlloc: %w", err)
	}
	dst, _, err := s.globalLock.Call(block)
	if dst == 0 {
		_, _, _ = s.globalFree.Call(block)
		return fmt.Errorf("GlobalLock: %w", err)
	}
	_, _, _ = s.moveMemory.Call(dst, uintptr(src), size)
	_, _, _ = s.globalUnlock.Call(block)
	if r, _, err := s.setClipboardData.Call(format, block); r == 0 {
		_, _, _ = s.globalFree.Call(block)
		return fmt.Errorf("SetClipboardData: %w", err)
	}
	return nil
}

// open opens the clipboard without an owner window (OpenClipboard(NULL)).
func (s *System) open() error {
	if r, _, err := s.openClipboard.Call(0); r == 0 {
		return err
	}
	return nil
}

// close releases the clipboard. A failure leaves nothing to undo: the data
// was already placed or read, so the result is not reported.
func (s *System) close() {
	_, _, _ = s.closeClipboard.Call()
}

// openWithRetry calls open up to attempts times, delay apart, because
// another application may hold the clipboard briefly. It gives up at once
// with ctx.Err() when ctx is done.
func openWithRetry(ctx context.Context, open func() error, attempts int, delay time.Duration) error {
	var err error
	for attempt := range attempts {
		if attempt > 0 {
			if waitErr := waitOrDone(ctx, delay); waitErr != nil {
				return waitErr
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = open(); err == nil {
			return nil
		}
	}
	return fmt.Errorf("clipboard is busy (another application has it open): %w", err)
}

func waitOrDone(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
