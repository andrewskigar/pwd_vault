// Package signals turns the process's termination signals (Ctrl+C, SIGTERM,
// SIGHUP) into context cancellation and shell exit codes.
package signals

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// InterruptedExitCode is the shell convention for a process stopped by
// SIGINT: 128 + 2.
const InterruptedExitCode = 128 + 2

// Received is the cancellation cause of a context stopped by a termination
// signal.
type Received struct{ Signal os.Signal }

func (e Received) Error() string { return fmt.Sprintf("received %v", e.Signal) }

// NotifyTermination returns a copy of parent that the first termination
// signal cancels with cause Received{sig}. The handler is then released,
// so a second signal gets Go's default action and a step that never checks
// the context (Argon2, the cooked-mode y/N read) cannot trap the user. stop
// releases it early and cancels the context.
func NotifyTermination(parent context.Context) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(parent)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, Termination()...)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer signal.Stop(sigs)
		select {
		case sig := <-sigs:
			cancel(Received{Signal: sig})
		case <-ctx.Done():
		}
	}()
	// Cancelling ends the goroutine, and both steps are safe to repeat.
	return ctx, func() {
		cancel(nil)
		<-finished
	}
}

// Watch calls cleanup and then exit(ExitCode(sig)) when a signal arrives on
// sigs. Once stop has returned, neither cleanup nor exit runs again.
func Watch(sigs <-chan os.Signal, cleanup func(), exit func(code int)) (stop func()) {
	stopped := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case sig := <-sigs:
			cleanup()
			exit(ExitCode(sig))
		case <-stopped:
		}
	}()
	return sync.OnceFunc(func() {
		close(stopped)
		<-finished
	})
}

// ExitCode follows the shell convention for a process stopped by a signal:
// 128 + its number. A signal without a number counts as SIGINT.
func ExitCode(sig os.Signal) int {
	n, ok := sig.(syscall.Signal)
	if !ok {
		return InterruptedExitCode
	}
	return 128 + int(n)
}

// ExitCodeOf reports which signal stopped ctx, so a shell or supervisor can
// tell SIGTERM (143) and SIGHUP (129) from Ctrl+C (130). A context cancelled
// without a signal counts as Ctrl+C.
func ExitCodeOf(ctx context.Context) int {
	if received, ok := errors.AsType[Received](context.Cause(ctx)); ok {
		return ExitCode(received.Signal)
	}
	return InterruptedExitCode
}
