// Command save_pwd is the composition root: it wires real process resources
// into the CLI adapter and nothing else.
package main

import (
	"context"
	"crypto/rand"
	"os"
	"os/signal"
	"time"

	"save_pwd/internal/adapters/cli"
	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run())
}

// run returns the exit code so the deferred signal release happens before
// os.Exit, which would skip it.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// The handler catches only the first Ctrl+C: it cancels ctx, which the
	// commands check between steps. Releasing it then gives a second Ctrl+C
	// Go's default behaviour, terminating the process, so a step that never
	// checks ctx (Argon2, the cooked-mode y/N read) cannot trap the user.
	// Hidden prompts read Ctrl+C as a byte in raw mode and do not depend on
	// this.
	go func() {
		<-ctx.Done()
		stop()
	}()

	return cli.Execute(ctx, os.Args[1:], cli.Deps{
		Streams:   cli.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Prompter:  cli.NewTerminalPrompter(os.Stdin, os.Stderr),
		LookupEnv: os.LookupEnv,
		ConfigDir: os.UserConfigDir,
		NewStore:  func(path string) app.VaultStore { return encfile.New(path, encfile.DefaultParams()) },
		Clock:     time.Now,
		Random:    rand.Reader,
		Version:   version,
	})
}
