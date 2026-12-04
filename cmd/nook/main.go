// Command nook is the composition root: it wires real process resources
// into the CLI adapter and nothing else.
package main

import (
	"context"
	"crypto/rand"
	"io"
	"os"
	"time"

	"nook/internal/adapters/agent"
	"nook/internal/adapters/cli"
	"nook/internal/adapters/cli/signals"
	"nook/internal/adapters/cli/terminal"
	"nook/internal/adapters/clipboard"
	"nook/internal/adapters/encfile"
	"nook/internal/app"
)

// kdfTarget is how long one Argon2id derivation should take on the machine
// that runs init: about a second per unlock with the master password, the
// usual balance between waiting and the cost of each guess to an attacker.
const kdfTarget = time.Second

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
	ctx, stop := signals.NotifyTermination(context.Background())
	defer stop()

	env := agent.Env{Executable: os.Executable, LookupEnv: os.LookupEnv, ConfigDir: os.UserConfigDir}
	return cli.Execute(ctx, os.Args[1:], cli.Deps{
		Streams:   cli.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Prompter:  terminal.NewPrompter(os.Stdin, os.Stderr, os.Exit),
		LookupEnv: os.LookupEnv,
		ConfigDir: os.UserConfigDir,
		NewStore: func(path string) app.VaultStore {
			// init tunes the cost so one unlock takes about kdfTarget here;
			// later saves never lower it.
			return encfile.New(path, encfile.DefaultParams()).Calibrate(kdfTarget)
		},
		Clock:        time.Now,
		Random:       rand.Reader,
		Version:      version,
		Clipboard:    clipboard.New(os.LookupEnv),
		After:        time.After,
		Agent:        agent.SystemClient(env),
		ServeAgent:   func(ctx context.Context) error { return agent.Serve(ctx, env) },
		OpenImport:   func(path string) (io.ReadCloser, error) { return os.Open(path) },
		WritePrivate: encfile.WritePrivateFile,
		Pretty:       terminal.StdoutIsPretty(os.Stdout, os.LookupEnv),
		ReadFile:     cli.ReadKeyFile,
	})
}
