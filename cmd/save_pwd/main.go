// Command save_pwd is the composition root: it wires real process resources
// into the CLI adapter and nothing else.
package main

import (
	"context"
	"crypto/rand"
	"os"
	"time"

	"save_pwd/internal/adapters/cli"
	"save_pwd/internal/adapters/clipboard"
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
	// The first Ctrl+C, SIGTERM or SIGHUP cancels ctx, which the commands
	// check between steps; a second one gets Go's default action. Hidden
	// prompts read Ctrl+C as a byte in raw mode and handle SIGTERM and SIGHUP
	// themselves, ending the process through os.Exit.
	ctx, stop := cli.NotifyTermination(context.Background())
	defer stop()

	return cli.Execute(ctx, os.Args[1:], cli.Deps{
		Streams:   cli.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Prompter:  cli.NewTerminalPrompter(os.Stdin, os.Stderr, os.Exit),
		LookupEnv: os.LookupEnv,
		ConfigDir: os.UserConfigDir,
		NewStore:  func(path string) app.VaultStore { return encfile.New(path, encfile.DefaultParams()) },
		Clock:     time.Now,
		Random:    rand.Reader,
		Version:   version,
		Clipboard: clipboard.New(os.LookupEnv),
		After:     time.After,
	})
}
