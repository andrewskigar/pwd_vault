package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// pipeBufferSize holds one whole frame in each direction.
	pipeBufferSize = frameHeaderSize + maxFrame
	// The agent opens a new instance right after each accept, so a client
	// that finds every instance connected retries for a moment.
	busyWait  = 500 * time.Millisecond
	busyRetry = 10 * time.Millisecond
)

var errPipeBusy = errors.New("every instance of the unlock agent's pipe stayed busy")

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// pipeConn is one connected pipe instance, either end. The handle is
// overlapped, so os.File runs it on the runtime poller, which gives it
// deadlines (I/O cancelled with CancelIoEx) and reads a broken pipe as EOF.
type pipeConn struct {
	file   *os.File
	handle windows.Handle
	addr   pipeAddr
}

func newPipeConn(h windows.Handle, name string) *pipeConn {
	return &pipeConn{file: os.NewFile(uintptr(h), name), handle: h, addr: pipeAddr(name)}
}

func (c *pipeConn) Read(p []byte) (int, error)         { return c.file.Read(p) }
func (c *pipeConn) Write(p []byte) (int, error)        { return c.file.Write(p) }
func (c *pipeConn) Close() error                       { return c.file.Close() }
func (c *pipeConn) LocalAddr() net.Addr                { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr               { return c.addr }
func (c *pipeConn) SetDeadline(t time.Time) error      { return c.file.SetDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.file.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.file.SetWriteDeadline(t) }

// pipeListener accepts clients on a named pipe. It always keeps one
// instance waiting, so clients rarely find the pipe busy.
type pipeListener struct {
	name   string
	name16 *uint16
	// sa holds the security descriptor every new instance gets.
	sa *windows.SecurityAttributes
	// ov and its event belong to the one ConnectNamedPipe in flight. They
	// live on the heap, where the kernel may write to them until it ends.
	ov *windows.Overlapped

	mu sync.Mutex
	// next is the instance waiting for a client.
	next windows.Handle
	// accepting is set while Accept waits on next; Accept then owns it.
	accepting bool
	closed    bool
}

// listenPipe creates the first instance of name, which fails when the pipe
// already exists (FILE_FLAG_FIRST_PIPE_INSTANCE): a pipe someone else made
// first is never shared. Every instance rejects remote clients and has a
// protected DACL granting only user.
func listenPipe(name string, user *windows.SID) (*pipeListener, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("unlock agent pipe name: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.String() + ")")
	if err != nil {
		return nil, fmt.Errorf("unlock agent pipe security: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	first, err := createPipeInstance(name16, sa, windows.FILE_FLAG_FIRST_PIPE_INSTANCE)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", name, err)
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(first)
		return nil, fmt.Errorf("listen on %s: %w", name, err)
	}
	return &pipeListener{
		name:   name,
		name16: name16,
		sa:     sa,
		ov:     &windows.Overlapped{HEvent: event},
		next:   first,
	}, nil
}

func createPipeInstance(name16 *uint16, sa *windows.SecurityAttributes, flags uint32) (windows.Handle, error) {
	return windows.CreateNamedPipe(name16,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, pipeBufferSize, pipeBufferSize, 0, sa)
}

// Accept waits for a client, then opens the next instance before it hands
// the connected one over.
func (l *pipeListener) Accept() (net.Conn, error) {
	h, err := l.beginAccept()
	if err != nil {
		return nil, err
	}
	return l.endAccept(h, l.awaitClient(h))
}

func (l *pipeListener) beginAccept() (windows.Handle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, net.ErrClosed
	}
	l.accepting = true
	return l.next, nil
}

// awaitClient returns once a client has connected to h, or Close cancelled
// the wait.
func (l *pipeListener) awaitClient(h windows.Handle) error {
	err := windows.ConnectNamedPipe(h, l.ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case errors.Is(err, windows.ERROR_NO_DATA):
		// The client came and already left; serving it fails harmlessly.
		return nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	// Close may have run before the wait began, when there was nothing to
	// cancel yet; it set closed first, so this check catches it.
	l.mu.Lock()
	if l.closed {
		_ = windows.CancelIoEx(h, l.ov)
	}
	l.mu.Unlock()
	var n uint32
	return windows.GetOverlappedResult(h, l.ov, &n, true)
}

func (l *pipeListener) endAccept(h windows.Handle, connectErr error) (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.accepting = false
	if l.closed {
		l.release()
		return nil, net.ErrClosed
	}
	if connectErr != nil {
		return nil, fmt.Errorf("wait for an unlock agent client: %w", connectErr)
	}
	next, err := createPipeInstance(l.name16, l.sa, 0)
	if err != nil {
		_ = windows.CloseHandle(h)
		l.next = windows.InvalidHandle
		return nil, fmt.Errorf("open the next instance of %s: %w", l.name, err)
	}
	l.next = next
	return newPipeConn(h, l.name), nil
}

// Close stops accepting. Connections already accepted stay open.
func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.accepting {
		// Accept owns the waiting instance and releases it once cancelled.
		_ = windows.CancelIoEx(l.next, l.ov)
		return nil
	}
	l.release()
	return nil
}

// release closes the waiting instance and the event; l.mu is held.
func (l *pipeListener) release() {
	if l.next != windows.InvalidHandle {
		_ = windows.CloseHandle(l.next)
		l.next = windows.InvalidHandle
	}
	_ = windows.CloseHandle(l.ov.HEvent)
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

// dialPipe opens name as a client: ErrNotRunning when no such pipe exists.
// The server may only identify the client, never impersonate it, so an
// endpoint squatter cannot act with the user's rights.
func dialPipe(ctx context.Context, name string) (net.Conn, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("unlock agent pipe name: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, busyWait)
	defer cancel()
	for {
		h, err := windows.CreateFile(name16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		switch {
		case err == nil:
			return newPipeConn(h, name), nil
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, ErrNotRunning
		case !errors.Is(err, windows.ERROR_PIPE_BUSY):
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		select {
		case <-ctx.Done():
			return nil, errPipeBusy
		case <-time.After(busyRetry):
		}
	}
}
