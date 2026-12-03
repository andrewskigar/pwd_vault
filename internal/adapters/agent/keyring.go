package agent

import "time"

// entry is one vault's key with its expiry. A key expires at whichever
// deadline comes first; a use restarts only the idle one.
type entry struct {
	key       []byte
	idle      time.Duration
	idleUntil time.Time
	maxUntil  time.Time
}

func (e *entry) expired(now time.Time) bool {
	return !now.Before(e.idleUntil) || !now.Before(e.maxUntil)
}

// keyring holds the vault keys by vault path. It is not safe for concurrent
// use; Server guards it.
type keyring struct {
	entries map[string]*entry
	// arena holds the key buffers, in memory locked in RAM where it can be.
	arena *keyArena
	// held records that a key was ever stored, so an empty keyring can tell
	// "never used" (the start grace applies) from "used up" (stop now).
	held bool
}

func newKeyring(lock func([]byte) error) keyring {
	return keyring{entries: make(map[string]*entry), arena: newKeyArena(lock)}
}

// put copies key into a buffer of the arena, wipes key, and replaces any
// key for path, restarting both deadlines. The new buffer is taken before
// the old one is released, so a replaced key's buffer stays zero.
func (r *keyring) put(path string, key []byte, idle, max time.Duration, now time.Time) {
	slot := r.arena.alloc()
	copy(slot, key)
	clear(key)
	r.forget(path)
	r.entries[path] = &entry{key: slot, idle: idle, idleUntil: now.Add(idle), maxUntil: now.Add(max)}
	r.held = true
}

// get returns path's key buffer itself, not a copy, and restarts its idle
// deadline. An expired key is wiped instead, so it is never handed out,
// even before the next sweep.
func (r *keyring) get(path string, now time.Time) ([]byte, bool) {
	e, ok := r.entries[path]
	if !ok {
		return nil, false
	}
	if e.expired(now) {
		r.forget(path)
		return nil, false
	}
	e.idleUntil = now.Add(e.idle)
	return e.key, true
}

func (r *keyring) forget(path string) {
	e, ok := r.entries[path]
	if !ok {
		return
	}
	r.arena.release(e.key)
	delete(r.entries, path)
}

func (r *keyring) sweep(now time.Time) {
	for path, e := range r.entries {
		if e.expired(now) {
			r.forget(path)
		}
	}
}

func (r *keyring) wipeAll() {
	for path := range r.entries {
		r.forget(path)
	}
}

// drained reports that the keyring held keys and now holds none.
func (r *keyring) drained() bool {
	return r.held && len(r.entries) == 0
}

// status returns how long path's key has until each deadline, without
// restarting the idle one. An expired key is wiped and reported absent.
// The idle time left is capped at the maximum time left: the key goes at
// whichever comes first.
func (r *keyring) status(path string, now time.Time) (idleLeft, maxLeft time.Duration, ok bool) {
	e, found := r.entries[path]
	if !found {
		return 0, 0, false
	}
	if e.expired(now) {
		r.forget(path)
		return 0, 0, false
	}
	maxLeft = e.maxUntil.Sub(now)
	return min(e.idleUntil.Sub(now), maxLeft), maxLeft, true
}
