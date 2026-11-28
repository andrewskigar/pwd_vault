package agent

import (
	"context"
	"crypto/rand"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Window messages and their parameters that wipe every key.
const (
	wmWTSSessionChange = 0x02B1
	wmPowerBroadcast   = 0x0218
	pbtAPMSuspend      = 0x0004
)

const (
	// msgStopWatch is posted to a watch's window once its context is done.
	msgStopWatch = 0x8000 // WM_APP
	// notifyForThisSession limits session notifications to the agent's own
	// session.
	notifyForThisSession = 0
	// sessionClassPrefix starts the name of each watch's window class. A
	// random suffix gives every watch a class of its own, so one watch
	// unregistering its class never races another creating a window.
	sessionClassPrefix = "save_pwd-agent-session-"
)

var (
	moduser32                     = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassEx           = moduser32.NewProc("RegisterClassExW")
	procUnregisterClass           = moduser32.NewProc("UnregisterClassW")
	procCreateWindowEx            = moduser32.NewProc("CreateWindowExW")
	procDestroyWindow             = moduser32.NewProc("DestroyWindow")
	procDefWindowProc             = moduser32.NewProc("DefWindowProcW")
	procGetMessage                = moduser32.NewProc("GetMessageW")
	procDispatchMessage           = moduser32.NewProc("DispatchMessageW")
	procPostMessage               = moduser32.NewProc("PostMessageW")
	modwtsapi32                   = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSRegisterSessionNotif   = modwtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotif = modwtsapi32.NewProc("WTSUnRegisterSessionNotification")
	sessionWindowProcCallback     = sync.OnceValue(func() uintptr { return windows.NewCallback(sessionWindowProc) })
	sessionWatches                = watchRegistry{byWindow: map[windows.HWND]*sessionWatch{}}
)

// wndClassEx is WNDCLASSEXW.
type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSm     windows.Handle
}

// winMsg is MSG.
type winMsg struct {
	hwnd    windows.HWND
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

// wipeEvents delivers the session lock, log-off and suspend events that
// wipe every key. A hidden window receives them until ctx is done.
func wipeEvents(ctx context.Context) (<-chan struct{}, error) {
	w, err := watchSession(ctx)
	if err != nil {
		return nil, err
	}
	return w.events, nil
}

// sessionWatch is one hidden window and the message loop that serves it.
type sessionWatch struct {
	hwnd windows.HWND
	// events holds at most one pending event: one is enough to wipe every
	// key, so later ones are dropped until it is received.
	events chan struct{}
	// stopped is closed once the window is gone and the loop has ended.
	stopped chan struct{}
}

func (w *sessionWatch) notify() {
	select {
	case w.events <- struct{}{}:
	default:
	}
}

// watchRegistry finds the watch of a window. Windows calls one window
// procedure for every window and it cannot carry a Go closure, while
// callbacks are a scarce resource that is never freed, so all watches share
// one procedure that looks its watch up here.
type watchRegistry struct {
	mu       sync.Mutex
	byWindow map[windows.HWND]*sessionWatch
}

func (r *watchRegistry) add(w *sessionWatch) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byWindow[w.hwnd] = w
}

func (r *watchRegistry) remove(hwnd windows.HWND) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byWindow, hwnd)
}

func (r *watchRegistry) find(hwnd windows.HWND) *sessionWatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byWindow[hwnd]
}

// watchSession opens the hidden window and starts its message loop. It
// returns once the window is registered for session notifications.
func watchSession(ctx context.Context) (*sessionWatch, error) {
	w := &sessionWatch{events: make(chan struct{}, 1), stopped: make(chan struct{})}
	started := make(chan error, 1)
	go w.run(ctx, started)
	if err := <-started; err != nil {
		return nil, err
	}
	go w.stopWhenDone(ctx)
	return w, nil
}

// run owns the window from creation to destruction. A window's messages
// reach only the thread that created it, and only that thread may destroy
// it, so the goroutine stays on one OS thread. It never unlocks the thread:
// the runtime then retires the thread with the goroutine instead of handing
// it, with its message queue, to other code.
func (w *sessionWatch) run(ctx context.Context, started chan<- error) {
	runtime.LockOSThread()
	defer close(w.stopped)
	class, err := registerSessionClass()
	if err != nil {
		started <- err
		return
	}
	defer class.unregister()
	hwnd, err := class.createHiddenWindow()
	if err != nil {
		started <- err
		return
	}
	defer destroyWindow(hwnd)
	w.hwnd = hwnd
	sessionWatches.add(w)
	defer sessionWatches.remove(hwnd)
	if err := registerSessionNotification(hwnd); err != nil {
		started <- err
		return
	}
	defer unregisterSessionNotification(hwnd)
	started <- nil
	w.loop(ctx)
}

// loop dispatches the thread's messages until the stop message arrives
// after ctx is done. A stop message posted by anyone else before then is
// dispatched like any other, so it cannot end the watch.
func (w *sessionWatch) loop(ctx context.Context) {
	var m winMsg
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			// 0 is WM_QUIT and -1 an error; neither leaves a loop to run.
			return
		}
		if m.hwnd == w.hwnd && m.message == msgStopWatch && ctx.Err() != nil {
			return
		}
		_, _, _ = procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// stopWhenDone posts the stop message once ctx is done. Posted messages are
// handled in order, so every message posted before it is handled first.
func (w *sessionWatch) stopWhenDone(ctx context.Context) {
	select {
	case <-ctx.Done():
		_ = postMessage(w.hwnd, msgStopWatch, 0)
	case <-w.stopped:
	}
}

// sessionWindowProc is the window procedure of every watch's window.
// Windows sends WM_POWERBROADCAST straight to it, never through the queue.
func sessionWindowProc(hwnd windows.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	if wipesKeys(msg, wParam) {
		if w := sessionWatches.find(hwnd); w != nil {
			w.notify()
		}
	}
	r, _, _ := procDefWindowProc.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r
}

func wipesKeys(msg uint32, wParam uintptr) bool {
	switch msg {
	case wmWTSSessionChange:
		return wParam == windows.WTS_SESSION_LOCK || wParam == windows.WTS_SESSION_LOGOFF
	case wmPowerBroadcast:
		return wParam == pbtAPMSuspend
	default:
		return false
	}
}

// sessionClass is a window class registered for one watch.
type sessionClass struct {
	name     *uint16
	instance windows.Handle
}

func registerSessionClass() (sessionClass, error) {
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &instance); err != nil {
		return sessionClass{}, fmt.Errorf("find the agent's module: %w", err)
	}
	name, err := windows.UTF16PtrFromString(sessionClassPrefix + rand.Text())
	if err != nil {
		return sessionClass{}, fmt.Errorf("name the session window class: %w", err)
	}
	wc := wndClassEx{wndProc: sessionWindowProcCallback(), instance: instance, className: name}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return sessionClass{}, fmt.Errorf("register the session window class: %w", err)
	}
	return sessionClass{name: name, instance: instance}, nil
}

func (c sessionClass) unregister() {
	_, _, _ = procUnregisterClass.Call(uintptr(unsafe.Pointer(c.name)), uintptr(c.instance))
}

// createHiddenWindow creates a top-level window that is never shown. A
// message-only window would be simpler, but Windows does not broadcast
// WM_POWERBROADCAST to message-only windows.
func (c sessionClass) createHiddenWindow() (windows.HWND, error) {
	r, _, err := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(c.name)), 0, 0,
		0, 0, 0, 0, 0, 0, uintptr(c.instance), 0)
	if r == 0 {
		return 0, fmt.Errorf("create the session window: %w", err)
	}
	return windows.HWND(r), nil
}

func destroyWindow(hwnd windows.HWND) {
	_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
}

func registerSessionNotification(hwnd windows.HWND) error {
	if err := procWTSRegisterSessionNotif.Find(); err != nil {
		return fmt.Errorf("find WTSRegisterSessionNotification: %w", err)
	}
	if r, _, err := procWTSRegisterSessionNotif.Call(uintptr(hwnd), notifyForThisSession); r == 0 {
		return fmt.Errorf("register for session notifications: %w", err)
	}
	return nil
}

func unregisterSessionNotification(hwnd windows.HWND) {
	_, _, _ = procWTSUnRegisterSessionNotif.Call(uintptr(hwnd))
}

func postMessage(hwnd windows.HWND, msg uint32, wParam uintptr) error {
	if r, _, err := procPostMessage.Call(uintptr(hwnd), uintptr(msg), wParam, 0); r == 0 {
		return fmt.Errorf("post message %#x: %w", msg, err)
	}
	return nil
}
