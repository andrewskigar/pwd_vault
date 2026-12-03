package agent

import (
	"os"

	"save_pwd/internal/app"
)

// keyArena hands out the buffers the keyring keeps vault keys in. They are
// cut from whole pages that are locked in RAM (lockMemory: mlock, or
// VirtualLock on Windows), so a held key is not written to swap or the page
// file. Locking is best effort: where the OS refuses (a memory-lock limit,
// or a platform without it) the page is used anyway, as before.
//
// Pages are never returned: a dropped key's slot is zeroed and reused, so
// the arena only grows to the most keys held at once, and a slot never moves
// (the Go garbage collector does not move heap objects, so the locked
// address range stays the slot's). Not safe for concurrent use; the keyring
// is guarded by the Server.
type keyArena struct {
	// lock locks a page in RAM: lockMemory unless the ServerConfig says.
	lock func([]byte) error
	// pageSize is how much is locked at a time; os.Getpagesize in production.
	pageSize int
	free     [][]byte
	pages    [][]byte
	// locked counts the pages lock succeeded on.
	locked int
}

func newKeyArena(lock func([]byte) error) *keyArena {
	return &keyArena{lock: lock, pageSize: max(os.Getpagesize(), app.VaultKeySize)}
}

// alloc returns a zeroed slot of app.VaultKeySize bytes. Its capacity is
// its length, so an append cannot spill into the next slot.
func (a *keyArena) alloc() []byte {
	if len(a.free) == 0 {
		a.grow()
	}
	slot := a.free[len(a.free)-1]
	a.free = a.free[:len(a.free)-1]
	return slot
}

// release zeroes slot and keeps it for reuse.
func (a *keyArena) release(slot []byte) {
	clear(slot)
	a.free = append(a.free, slot)
}

func (a *keyArena) grow() {
	page := make([]byte, a.pageSize)
	if a.lock(page) == nil {
		a.locked++
	}
	a.pages = append(a.pages, page)
	// Pushed last to first, so alloc hands them out in address order.
	for off := len(page) - app.VaultKeySize; off >= 0; off -= app.VaultKeySize {
		a.free = append(a.free, page[off:off+app.VaultKeySize:off+app.VaultKeySize])
	}
}
