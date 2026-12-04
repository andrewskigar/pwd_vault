package signals

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// Watch is the signal path behind the raw-mode terminal prompt, so
// it is tested directly with a fake channel, cleanup and exit; the TTY wrapper
// is verified by hand.

// eventLog records cleanup and exit calls in the order the watcher made them.
type eventLog struct {
	mu     sync.Mutex
	events []string
	exited chan struct{}
}

func newEventLog() *eventLog { return &eventLog{exited: make(chan struct{})} }

func (l *eventLog) cleanup() { l.record("cleanup") }

func (l *eventLog) exit(code int) {
	l.record(fmt.Sprintf("exit(%d)", code))
	close(l.exited)
}

func (l *eventLog) record(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// fakeSignal is an os.Signal that is not a syscall.Signal.
type fakeSignal struct{}

func (fakeSignal) String() string { return "fake" }
func (fakeSignal) Signal()        {}

func TestWatchCleansUpThenExits(t *testing.T) {
	tests := []struct {
		name string
		sig  os.Signal
		want []string
	}{
		{name: "SIGTERM", sig: syscall.SIGTERM, want: []string{"cleanup", "exit(143)"}},
		{name: "SIGHUP", sig: syscall.SIGHUP, want: []string{"cleanup", "exit(129)"}},
		{name: "SIGINT", sig: os.Interrupt, want: []string{"cleanup", "exit(130)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := newEventLog()
			sigs := make(chan os.Signal, 1)
			stop := Watch(sigs, log.cleanup, log.exit)

			sigs <- tt.sig

			select {
			case <-log.exited:
			case <-time.After(5 * time.Second):
				t.Fatalf("no exit within 5s; events %v", log.snapshot())
			}
			stop()
			if got := log.snapshot(); !slices.Equal(got, tt.want) {
				t.Fatalf("events = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWatchIgnoresSignalsAfterStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := newEventLog()
		sigs := make(chan os.Signal, 1)
		stop := Watch(sigs, log.cleanup, log.exit)

		stop()
		sigs <- syscall.SIGTERM

		// stop waits for the watcher to finish, so nothing can be listening
		// any more. Wait returns once every goroutine in the bubble is
		// blocked, so a broken watcher that still runs has handled the
		// signal by then, with no guessed pause.
		synctest.Wait()
		if got := log.snapshot(); len(got) != 0 {
			t.Fatalf("events after stop = %v, want none", got)
		}
	})
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		sig  os.Signal
		want int
	}{
		{name: "SIGHUP", sig: syscall.SIGHUP, want: 129},
		{name: "SIGINT", sig: os.Interrupt, want: 130},
		{name: "SIGKILL", sig: syscall.SIGKILL, want: 137},
		{name: "SIGTERM", sig: syscall.SIGTERM, want: 143},
		{name: "not a syscall.Signal", sig: fakeSignal{}, want: 130},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExitCode(tt.sig); got != tt.want {
				t.Fatalf("ExitCode(%v) = %d, want %d", tt.sig, got, tt.want)
			}
		})
	}
}
