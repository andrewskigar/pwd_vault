package agent

import "time"

const (
	// agentCommand is the hidden save_pwd subcommand that runs Serve.
	agentCommand = "agent"
	// sweepEvery is how often a running agent drops expired keys.
	sweepEvery = time.Second
)

// Env is the process environment the agent reads; main passes the os
// functions.
type Env struct {
	Executable func() (string, error)
	LookupEnv  func(key string) (string, bool)
	ConfigDir  func() (string, error)
}
