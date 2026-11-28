package agent

import "context"

// wipeEvents delivers the session lock, log-off and suspend events that
// wipe every key. They are not watched yet, so the channel is nil and never
// fires.
func wipeEvents(ctx context.Context) (<-chan struct{}, error) {
	return nil, nil
}
