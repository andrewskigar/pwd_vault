// Package cli is the driving adapter: the cobra command tree, its I/O and the
// mapping from errors to process exit codes.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	// exitInterrupted is the shell convention for a process stopped by
	// SIGINT: 128 + 2.
	exitInterrupted = 130

	programName = "save_pwd"
	helpHint    = "Run 'save_pwd --help' for usage."
)

// Streams are the process's standard streams.
type Streams struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

// Clipboard is the system clipboard as plain text. Set with "" clears it.
// Implementations never put the text in an error message or on a command line.
type Clipboard interface {
	Set(ctx context.Context, text string) error
	Get(ctx context.Context) (string, error)
}

// Agent holds the vault keys of unlocked vaults between commands. vault is
// the absolute, symlink-resolved vault path. Its Get (which also restarts the
// key's idle timer) and Forget are the core's app.KeyCache, which
// app.Service.Unlock drives; Put and Lock serve only unlock, passwd and lock.
// Implementations never print, log or persist a key.
type Agent interface {
	app.KeyCache
	// Put hands the agent vault's key with its idle timeout and maximum
	// lifetime, starting an agent when none runs. It copies the key's bytes.
	Put(ctx context.Context, vault string, key app.VaultKey, idle, max time.Duration) error
	// Lock wipes every key and stops the agent; no agent is not an error.
	Lock(ctx context.Context) error
	// Status reports whether the agent holds vault's key and, if so, how long
	// until it locks: idleLeft unless a command uses it, maxLeft at the
	// latest. No agent or no key is unlocked false with a nil error. It does
	// not count as a use.
	Status(ctx context.Context, vault string) (idleLeft, maxLeft time.Duration, unlocked bool, err error)
}

// Deps is the composition boundary: every field is a distinct, required port.
type Deps struct {
	Streams   Streams
	Prompter  Prompter
	LookupEnv func(key string) (string, bool)
	ConfigDir func() (string, error)
	NewStore  func(path string) app.VaultStore
	Clock     app.Clock
	Random    io.Reader
	Version   string
	// Clipboard is where get --copy puts the password and clears it again.
	Clipboard Clipboard
	// After is time.After in production: it times the get --copy countdown,
	// so tests can end the countdown without sleeping.
	After func(d time.Duration) <-chan time.Time
	// Agent caches vault keys after unlock, so later commands need no
	// master password.
	Agent Agent
	// ServeAgent runs the agent itself, for the hidden agent subcommand that
	// unlock starts. main wires it, because only main knows the agent adapter.
	ServeAgent func(ctx context.Context) error
	// OpenImport opens the file import reads; main wires os.Open.
	OpenImport func(path string) (io.ReadCloser, error)
	// WritePrivate creates the file export writes: owner-only before any
	// byte, never over an existing file (fs.ErrExist).
	WritePrivate func(path string, data []byte) error
	// Pretty styles get's block and list's table for a person (colour, rules,
	// how far off an expiry is). main sets it from PrettyOutput; false keeps
	// the plain format scripts and pipes rely on.
	Pretty bool
	// ReadFile reads a key file; main wires a size-capped os.ReadFile.
	ReadFile func(path string) ([]byte, error)
}

// usageError marks a problem with how the command was invoked (exit 2).
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// runError marks a failure that happened while a command was running (exit 1).
// Anything cobra returns without this mark failed during parsing, which is a
// usage error.
type runError struct{ err error }

func (e runError) Error() string { return e.err.Error() }
func (e runError) Unwrap() error { return e.err }

// Execute runs one invocation and returns the process exit code.
func Execute(ctx context.Context, args []string, d Deps) int {
	root := newRootCommand(d)
	root.SetArgs(args)
	root.SetIn(d.Streams.In)
	root.SetOut(d.Streams.Out)
	root.SetErr(d.Streams.Err)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitOK
	}
	code := exitCode(err)
	if code == exitInterrupted {
		// The user stopped the command; which step was cut short is noise.
		err = ErrInterrupted
		code = interruptedExitCode(ctx)
	}
	fmt.Fprintf(d.Streams.Err, "%s: %v\n", programName, err)
	if code == exitUsage {
		fmt.Fprintln(d.Streams.Err, helpHint)
	}
	return code
}

func exitCode(err error) int {
	// First, so the usage and run marks wrapping an interrupt never hide it.
	if errors.Is(err, ErrInterrupted) || errors.Is(err, context.Canceled) {
		return exitInterrupted
	}
	if _, ok := errors.AsType[usageError](err); ok {
		return exitUsage
	}
	if _, ok := errors.AsType[runError](err); ok {
		return exitFailure
	}
	return exitUsage
}

// interruptedExitCode reports which signal stopped the command, so a shell or
// supervisor can tell SIGTERM (143) and SIGHUP (129) from Ctrl+C (130).
func interruptedExitCode(ctx context.Context) int {
	if se, ok := errors.AsType[SignalError](context.Cause(ctx)); ok {
		return signalExitCode(se.Signal)
	}
	return exitInterrupted
}

func newRootCommand(d Deps) *cobra.Command {
	root := &cobra.Command{
		Use:           programName,
		Short:         "Store credentials in an encrypted vault file",
		Version:       d.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	var opts rootOptions
	root.PersistentFlags().StringVar(&opts.vaultPath, "vault", "", "path of the vault file")
	root.PersistentFlags().BoolVar(&opts.passwordStdin, "password-stdin", false,
		"read the master password from the first line of stdin instead of prompting")
	root.PersistentFlags().BoolVar(&opts.noAgent, flagNoAgent, false,
		"never use the unlock agent; always ask for the master password")
	root.PersistentFlags().StringVar(&opts.keyFile, flagKeyFile, "",
		"key file the vault needs besides the master password (or "+envKeyFile+")")
	secrets := &secretSource{
		opts: &opts, prompter: d.Prompter, lines: newLineReader(d.Streams.In),
		lookupEnv: d.LookupEnv, readFile: d.ReadFile, writePrivate: d.WritePrivate, random: d.Random,
	}

	root.AddCommand(newGenerateCommand(d))
	locator := vaultLocator{opts: &opts, lookupEnv: d.LookupEnv, configDir: d.ConfigDir}

	root.AddCommand(newInitCommand(d, locator, secrets))
	root.AddCommand(newAddCommand(d, locator, secrets))
	root.AddCommand(newGetCommand(d, locator, secrets))
	root.AddCommand(newListCommand(d, locator, secrets))
	root.AddCommand(newAuditCommand(d, locator, secrets))
	root.AddCommand(newUpdateCommand(d, locator, secrets))
	root.AddCommand(newDeleteCommand(d, locator, secrets))
	root.AddCommand(newRenameCommand(d, locator, secrets))
	root.AddCommand(newImportCommand(d, locator, secrets))
	root.AddCommand(newExportCommand(d, locator, secrets))
	root.AddCommand(newPasswdCommand(d, locator, secrets))
	root.AddCommand(newUnlockCommand(d, locator, secrets))
	root.AddCommand(newLockCommand(d, locator))
	root.AddCommand(newStatusCommand(d, locator))
	root.AddCommand(newAgentCommand(d))
	// save_pwd completion bash|zsh|fish|powershell prints a completion script;
	// these commands complete entry names while the vault is unlocked.
	names := entryNameCompletion(d, locator, secrets)
	for _, c := range root.Commands() {
		switch c.Name() {
		case "get", "update", "delete", "rename":
			c.ValidArgsFunction = names
		}
	}
	return root
}

// action adapts a command body to cobra, marking its errors as run failures
// unless the body already classified them as usage errors. A value the domain
// rejects (domain.ErrInvalid) is a usage error too, even when it was read
// after the unlock, such as an entry password or notes from stdin.
func action(body func(cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		err := body(cmd, args)
		if err == nil {
			return nil
		}
		if _, ok := errors.AsType[usageError](err); ok {
			return err
		}
		if errors.Is(err, domain.ErrInvalid) {
			return usageError{err: err}
		}
		return runError{err: err}
	}
}
