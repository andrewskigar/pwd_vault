package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"nook/internal/adapters/cli/render"
	"nook/internal/passgen"
)

const (
	flagGenerate    = "generate"
	flagLength      = "length"
	flagNoSymbols   = "no-symbols"
	flagNoAmbiguous = "no-ambiguous"
	flagWords       = "words"
)

// generationFlags is the one definition of the flags that shape a generated
// password, shared by every command that generates one.
type generationFlags struct {
	length      int
	noSymbols   bool
	noAmbiguous bool
	words       int
}

func (g *generationFlags) register(fs *pflag.FlagSet) {
	fs.IntVar(&g.length, flagLength, passgen.DefaultLength, "password length")
	fs.BoolVar(&g.noSymbols, flagNoSymbols, false, "leave out symbol characters")
	fs.BoolVar(&g.noAmbiguous, flagNoAmbiguous, false, "leave out look-alike characters (O0o1lI)")
	fs.IntVar(&g.words, flagWords, passgen.DefaultWords,
		fmt.Sprintf("generate a passphrase of this many words (%d to %d) instead of a password", passgen.MinWords, passgen.MaxWords))
}

// policy builds the password policy, or with --words a passphrase policy;
// --words with a character option is a usage error, not a silent choice.
func (g generationFlags) policy(fs *pflag.FlagSet) (passgen.Policy, error) {
	if fs.Changed(flagWords) {
		for _, name := range []string{flagLength, flagNoSymbols, flagNoAmbiguous} {
			if fs.Changed(name) {
				return passgen.Policy{}, mutuallyExclusive(flagWords, name)
			}
		}
		return passgen.NewPassphrasePolicy(g.words)
	}
	classes := passgen.AllClasses
	if g.noSymbols {
		classes &^= passgen.Symbols
	}
	ambiguity := passgen.AllowAmbiguous
	if g.noAmbiguous {
		ambiguity = passgen.ExcludeAmbiguous
	}
	return passgen.NewPolicy(g.length, classes, ambiguity)
}

// optionalGeneration is --generate plus the generation flags, for commands
// whose entry password is prompted unless --generate asks for a random one.
type optionalGeneration struct {
	enabled bool
	flags   generationFlags
}

func (o *optionalGeneration) register(fs *pflag.FlagSet) {
	fs.BoolVar(&o.enabled, flagGenerate, false, "generate a random entry password instead of prompting")
	o.flags.register(fs)
}

// policy reports whether a password is to be generated and with which policy.
// Generation flags without --generate are rejected rather than ignored, so a
// user never believes a length took effect when it did not.
func (o optionalGeneration) policy(fs *pflag.FlagSet) (passgen.Policy, bool, error) {
	if !o.enabled {
		for _, name := range []string{flagLength, flagNoSymbols, flagNoAmbiguous, flagWords} {
			if fs.Changed(name) {
				return passgen.Policy{}, false, fmt.Errorf("--%s requires --%s", name, flagGenerate)
			}
		}
		return passgen.Policy{}, false, nil
	}
	p, err := o.flags.policy(fs)
	if err != nil {
		return passgen.Policy{}, false, err
	}
	return p, true, nil
}

func newGenerateCommand(env *commandEnv) *cobra.Command {
	var flags generationFlags
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Print a random password, or with --words a passphrase",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			policy, err := flags.policy(cmd.Flags())
			if err != nil {
				return usageError{err: err}
			}
			return printGenerated(env.Streams, env.Random, policy)
		}),
	}
	flags.register(cmd.Flags())
	return cmd
}

func printGenerated(s Streams, random io.Reader, policy passgen.Policy) error {
	pw, err := passgen.New(random).Generate(policy)
	if err != nil {
		return err
	}
	defer pw.Wipe()
	if err := render.WriteLine(s.Out, pw.Bytes()); err != nil {
		return fmt.Errorf("write password: %w", err)
	}
	warnIfWeak(s.Err, policy)
	return nil
}

// warnIfWeak flags a short but accepted length on stderr.
func warnIfWeak(w io.Writer, policy passgen.Policy) {
	switch {
	case !policy.IsWeak():
	case policy.Words() > 0:
		warnf(w, "a %d-word passphrase is weak; use at least %d words", policy.Words(), passgen.WeakBelowWords)
	default:
		warnf(w, "a %d-character password is weak; use at least %d", policy.Length(), passgen.WeakBelow)
	}
}
