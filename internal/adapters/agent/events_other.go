//go:build !windows

package agent

import "context"

// wipeEvents delivers the platform's events that wipe every key. Other
// systems report none, so the channel is nil and never fires.
func wipeEvents(ctx context.Context) (<-chan struct{}, error) {
	return nil, nil
}
