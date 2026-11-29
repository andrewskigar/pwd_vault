package agent

import "time"

// SetReadTimeout replaces the per-connection read deadline, so tests can
// drive a stalled client without waiting 5 s. Call it before Serve.
func SetReadTimeout(s *Server, d time.Duration) { s.readTimeout = d }

// HeldKeys returns the key buffers the keyring holds right now, by vault
// path. They are the keyring's own buffers, not copies, so a test can check
// later that the server zeroed them.
func HeldKeys(s *Server) map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	held := make(map[string][]byte, len(s.ring.entries))
	for path, e := range s.ring.entries {
		held[path] = e.key
	}
	return held
}

// StartWait and RedialEvery are how long Put waits for a freshly started
// agent and how often it re-dials meanwhile.
const (
	StartWait   = startWait
	RedialEvery = redialEvery
)
