package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// SignalError is the cancellation cause of a context stopped by a
// termination signal. Execute exits with 128 + its signal number.
type SignalError struct{ Signal os.Signal }

func (e SignalError) Error() string { return fmt.Sprintf("received %v", e.Signal) }

// NotifyTermination returns a copy of parent that the first termination
// signal cancels with cause SignalError{sig}. The handler is then released,
// so a second signal gets Go's default action and a step that never checks
// the context (Argon2, the cooked-mode y/N read) cannot trap the user. stop
// releases it early and cancels the context.
func NotifyTermination(parent context.Context) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(parent)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, TerminationSignals()...)
	released := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer signal.Stop(sigs)
		select {
		case sig := <-sigs:
			cancel(SignalError{Signal: sig})
		case <-released:
		case <-ctx.Done():
		}
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			close(released)
			<-finished
			cancel(nil)
		})
	}
}

// watchTermination calls cleanup and then exit(128+n) when signal n arrives
// on sigs. Once stop has returned, neither cleanup nor exit runs again.
func watchTermination(sigs <-chan os.Signal, cleanup func(), exit func(code int)) (stop func()) {
	stopped := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case sig := <-sigs:
			cleanup()
			exit(signalExitCode(sig))
		case <-stopped:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopped)
			<-finished
		})
	}
}

// signalExitCode follows the shell convention for a process stopped by a
// signal: 128 + its number. A signal without a number counts as SIGINT.
func signalExitCode(sig os.Signal) int {
	n, ok := sig.(syscall.Signal)
	if !ok {
		return exitInterrupted
	}
	return 128 + int(n)
}
