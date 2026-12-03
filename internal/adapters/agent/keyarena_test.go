package agent

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
	"unsafe"
)

// within reports whether slot lies inside page.
func within(slot, page []byte) bool {
	start := uintptr(unsafe.Pointer(unsafe.SliceData(page)))
	s := uintptr(unsafe.Pointer(unsafe.SliceData(slot)))
	return s >= start && s+uintptr(len(slot)) <= start+uintptr(len(page))
}

func fakeArena(lockErr error) (*keyArena, *[][]byte) {
	var lockedPages [][]byte
	a := &keyArena{pageSize: 128, lock: func(b []byte) error {
		lockedPages = append(lockedPages, b)
		return lockErr
	}}
	return a, &lockedPages
}

func TestKeyArenaCutsKeySlotsFromLockedPages(t *testing.T) {
	t.Parallel()

	a, lockedPages := fakeArena(nil)
	var slots [][]byte
	for range 5 { // 4 slots per 128-byte page, so a second page
		s := a.alloc()
		if len(s) != 32 || cap(s) != 32 {
			t.Fatalf("slot len %d cap %d, want 32 and 32", len(s), cap(s))
		}
		if !bytes.Equal(s, make([]byte, 32)) {
			t.Fatal("a new slot is not zero")
		}
		s[0] = byte(len(slots) + 1)
		slots = append(slots, s)
	}

	if len(*lockedPages) != 2 || a.locked != 2 {
		t.Fatalf("locked %d pages (count %d), want 2", len(*lockedPages), a.locked)
	}
	for i, s := range slots {
		if !slices.ContainsFunc(*lockedPages, func(p []byte) bool { return within(s, p) }) {
			t.Fatalf("slot %d is outside every locked page", i)
		}
		if s[0] != byte(i+1) {
			t.Fatalf("slot %d was overwritten by another slot", i)
		}
	}
}

func TestKeyArenaStillServesWhenLockingIsRefused(t *testing.T) {
	t.Parallel()

	a, lockedPages := fakeArena(errors.New("RLIMIT_MEMLOCK reached"))
	if s := a.alloc(); len(s) != 32 {
		t.Fatalf("slot len %d, want 32", len(s))
	}
	if len(*lockedPages) != 1 || a.locked != 0 {
		t.Fatalf("lock tried %d times, locked count %d; want 1 and 0", len(*lockedPages), a.locked)
	}
}

func TestKeyArenaZeroesAndReusesReleasedSlots(t *testing.T) {
	t.Parallel()

	a, lockedPages := fakeArena(nil)
	s := a.alloc()
	copy(s, bytes.Repeat([]byte{0xAB}, 32))

	a.release(s)

	if !bytes.Equal(s, make([]byte, 32)) {
		t.Fatal("a released slot was not zeroed")
	}
	again := a.alloc()
	if unsafe.SliceData(again) != unsafe.SliceData(s) {
		t.Fatal("the released slot was not reused")
	}
	if len(*lockedPages) != 1 {
		t.Fatalf("locked %d pages, want the arena not to grow", len(*lockedPages))
	}
}

func TestKeyringKeepsKeysInTheArenaAndWipesTheCopyItWasGiven(t *testing.T) {
	t.Parallel()

	a, lockedPages := fakeArena(nil)
	r := keyring{entries: map[string]*entry{}, arena: a}
	given := bytes.Repeat([]byte{0x11}, 32)

	r.put("/v", given, time.Minute, time.Hour, time.Unix(0, 0))

	if !bytes.Equal(given, make([]byte, 32)) {
		t.Fatal("the key put was given is not wiped")
	}
	held, ok := r.get("/v", time.Unix(0, 0))
	if !ok || !bytes.Equal(held, bytes.Repeat([]byte{0x11}, 32)) {
		t.Fatalf("held key = %x (%v), want the key put", held, ok)
	}
	if !within(held, (*lockedPages)[0]) {
		t.Fatal("the held key is outside the arena's locked page")
	}

	r.put("/v", bytes.Repeat([]byte{0x22}, 32), time.Minute, time.Hour, time.Unix(0, 0))
	if !bytes.Equal(held, make([]byte, 32)) {
		t.Fatal("the replaced key's buffer is not zero")
	}
}
