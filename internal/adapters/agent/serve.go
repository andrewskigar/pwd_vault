//go:build windows || linux || darwin || freebsd

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

var errOtherUser = errors.New("the process at the other end runs as another user")

// serveOn runs an agent until it stops (see Server.Serve). It hardens the
// process before listen runs, so no key reaches a process a crash could
// still dump; checkPeer vets every connection and checkReader every get.
func serveOn(ctx context.Context, listen func() (net.Listener, error), checkPeer, checkReader func(net.Conn) error) error {
	if err := harden(); err != nil {
		return err
	}
	lis, err := listen()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wipe, err := wipeEvents(ctx)
	if err != nil {
		_ = lis.Close()
		return fmt.Errorf("watch for session lock and suspend: %w", err)
	}
	ticker := time.NewTicker(sweepEvery)
	defer ticker.Stop()
	return NewServer(ServerConfig{
		Listener:       lis,
		CheckPeer:      checkPeer,
		CheckKeyReader: checkReader,
		Now:            time.Now,
		Tick:           ticker.C,
		Wipe:           wipe,
	}).Serve(ctx)
}

// unreachableClient fails every operation with err; it stands in when no
// endpoint can be named.
func unreachableClient(err error) *Client {
	return NewClient(ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, err },
		CheckPeer: func(net.Conn) error { return err },
		Start:     func(context.Context) error { return err },
	})
}

// detachedStart returns the Start of SystemClient: it runs `exe agent` as a
// detached process (startDetached of each OS) and does not wait for it.
func detachedStart(env Env) func(context.Context) error {
	return func(context.Context) error {
		exe, err := env.Executable()
		if err != nil {
			return fmt.Errorf("find the save_pwd executable: %w", err)
		}
		return startDetached(exe)
	}
}
