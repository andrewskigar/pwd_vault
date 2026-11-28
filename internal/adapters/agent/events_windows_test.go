package agent

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// hookEventWait is how soon a posted message must become an event.
	hookEventWait = time.Second
	// hookStopWait bounds the wait for the hook to stop, so a broken hook
	// fails the test instead of hanging it.
	hookStopWait = 5 * time.Second
)

// pbtAPMResumeAutomatic is the power event of waking up, which the hook
// must ignore.
const pbtAPMResumeAutomatic = 0x0012

// runningHook is a wipeEvents hook started by a test, with the window and
// message loop behind it.
type runningHook struct {
	t      *testing.T
	events <-chan struct{}
	watch  *sessionWatch
	cancel context.CancelFunc
}

// startHook calls wipeEvents and finds the watch behind its channel. The
// test's end stops it.
func startHook(t *testing.T) *runningHook {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	events, err := wipeEvents(ctx)
	if err != nil {
		cancel()
		t.Fatalf("wipeEvents: %v", err)
	}
	h := &runningHook{t: t, events: events, cancel: cancel}
	t.Cleanup(h.stop)
	if events == nil {
		t.Fatal("wipeEvents returned a nil channel")
	}
	h.watch = watchDelivering(events)
	if h.watch == nil {
		t.Fatal("no session watch delivers on the channel wipeEvents returned")
	}
	return h
}

// watchDelivering finds the live session watch whose events are events.
func watchDelivering(events <-chan struct{}) *sessionWatch {
	sessionWatches.mu.Lock()
	defer sessionWatches.mu.Unlock()
	for _, w := range sessionWatches.byWindow {
		if (<-chan struct{})(w.events) == events {
			return w
		}
	}
	return nil
}

// post posts a message to the hook's window, as Windows does.
func (h *runningHook) post(msg uint32, wParam uintptr) {
	h.t.Helper()
	if err := postMessage(h.watch.hwnd, msg, wParam); err != nil {
		h.t.Fatalf("PostMessage(%#x, %#x): %v", msg, wParam, err)
	}
}

// stop cancels the hook's context and waits until its loop has ended. The
// loop handles posted messages in order, so every message posted before
// stop has been handled once it returns.
func (h *runningHook) stop() {
	h.t.Helper()
	h.cancel()
	if h.watch == nil {
		return
	}
	select {
	case <-h.watch.stopped:
	case <-time.After(hookStopWait):
		h.t.Fatal("the message loop did not end after the context was cancelled")
	}
}

func (h *runningHook) expectEvent() {
	h.t.Helper()
	select {
	case <-h.events:
	case <-time.After(hookEventWait):
		h.t.Fatalf("no event within %v", hookEventWait)
	}
}

// assertNoEventLeft checks, after stop, that no event is waiting.
func (h *runningHook) assertNoEventLeft() {
	h.t.Helper()
	select {
	case <-h.events:
		h.t.Fatal("an event is waiting, want none")
	default:
	}
}

func TestWipeEventsOpensAHiddenWindow(t *testing.T) {
	h := startHook(t)

	if !windows.IsWindow(h.watch.hwnd) {
		t.Fatal("the hook's window does not exist")
	}
	if windows.IsWindowVisible(h.watch.hwnd) {
		t.Fatal("the hook's window is visible, want it hidden")
	}
}

func TestWipeEventsSignalsLockLogoffAndSuspend(t *testing.T) {
	cases := []struct {
		name   string
		msg    uint32
		wParam uintptr
	}{
		{"session lock", wmWTSSessionChange, windows.WTS_SESSION_LOCK},
		{"session logoff", wmWTSSessionChange, windows.WTS_SESSION_LOGOFF},
		{"suspend", wmPowerBroadcast, pbtAPMSuspend},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startHook(t)

			h.post(tc.msg, tc.wParam)
			h.expectEvent()
			h.stop()
			h.assertNoEventLeft()
		})
	}
}

func TestWipeEventsIgnoresUnlockLogonAndResume(t *testing.T) {
	cases := []struct {
		name   string
		msg    uint32
		wParam uintptr
	}{
		{"session unlock", wmWTSSessionChange, windows.WTS_SESSION_UNLOCK},
		{"session logon", wmWTSSessionChange, windows.WTS_SESSION_LOGON},
		{"resume", wmPowerBroadcast, pbtAPMResumeAutomatic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startHook(t)

			h.post(tc.msg, tc.wParam)
			h.stop()
			h.assertNoEventLeft()
		})
	}
}

func TestWipeEventsStopsWithItsContext(t *testing.T) {
	first := startHook(t)
	hwnd := first.watch.hwnd

	first.stop()
	if windows.IsWindow(hwnd) {
		t.Fatal("the hook's window still exists after the context was cancelled")
	}
	if watchDelivering(first.events) != nil {
		t.Fatal("the stopped watch is still registered")
	}

	second := startHook(t)
	if !windows.IsWindow(second.watch.hwnd) {
		t.Fatal("the second hook's window does not exist")
	}
	second.post(wmWTSSessionChange, windows.WTS_SESSION_LOCK)
	second.expectEvent()
}
