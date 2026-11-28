// Package agent is the unlock agent of ADR-0005: a background save_pwd
// process that holds the vault keys of unlocked vaults in memory, and the
// client that the CLI uses to reach it (it implements cli.Agent).
//
// This half is platform-neutral. The transport (listener, dial, peer check)
// and the way an agent is started are injected, so Server and Client run the
// same over a named pipe, a Unix socket or an in-memory pipe.
//
// Keys are secrets: the package never prints, logs or formats one, never
// writes one to disk, and zeroes every key buffer before dropping it.
package agent
