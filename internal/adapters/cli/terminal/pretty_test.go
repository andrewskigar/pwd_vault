package terminal_test

import (
	"testing"

	"nook/internal/adapters/cli/terminal"
)

func TestPrettyOutputOnlyOnATerminalWithoutNoColor(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		terminal bool
		env      map[string]string
		want     bool
	}{
		{name: "terminal", terminal: true, want: true},
		{name: "pipe", terminal: false, want: false},
		{name: "NO_COLOR", terminal: true, env: map[string]string{"NO_COLOR": "1"}, want: false},
		{name: "empty NO_COLOR", terminal: true, env: map[string]string{"NO_COLOR": ""}, want: true},
		{name: "dumb terminal", terminal: true, env: map[string]string{"TERM": "dumb"}, want: false},
	} {
		lookupEnv := func(key string) (string, bool) {
			v, ok := tt.env[key]
			return v, ok
		}
		if got := terminal.PrettyOutput(tt.terminal, lookupEnv); got != tt.want {
			t.Errorf("%s: PrettyOutput = %v, want %v", tt.name, got, tt.want)
		}
	}
}
