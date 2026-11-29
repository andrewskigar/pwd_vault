package agent_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"save_pwd/internal/adapters/agent"
)

// localSystem is a SID that is never the test's user, for the peer checks.
const localSystem = "S-1-5-18"

// testPipeName is a pipe name no other test or agent uses.
func testPipeName() string {
	return `\\.\pipe\save_pwd-agent-test-` + rand.Text()
}

func currentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("token user: %v", err)
	}
	return user.User.Sid
}

func noStart(t *testing.T) func(context.Context) error {
	return func(context.Context) error {
		t.Error("Start called")
		return errors.New("this test starts no agent")
	}
}

// servedPipe is ServePipe running in a goroutine.
type servedPipe struct {
	t    *testing.T
	done chan error
}

// startServe runs the production agent on name, with clients checked
// against peerSID ("" for the current user), and waits until it listens.
// The test's end stops it.
func startServe(t *testing.T, name, peerSID string) *servedPipe {
	t.Helper()
	return startServeFunc(t, name, func(ctx context.Context) error { return agent.ServePipe(ctx, name, peerSID) })
}

// startServeFunc runs serve, an agent on the pipe name, until the test ends.
func startServeFunc(t *testing.T, name string, serve func(ctx context.Context) error) *servedPipe {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	sp := &servedPipe{t: t, done: make(chan error, 1)}
	go func() { sp.done <- serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-sp.done:
			if err != nil {
				t.Errorf("ServePipe = %v, want nil", err)
			}
		case <-time.After(waitLimit):
			t.Error("ServePipe did not return after the test")
		}
	})
	sp.waitListening(name)
	return sp
}

// waitListening polls with a harmless Get until something answers on name.
func (sp *servedPipe) waitListening(name string) {
	sp.t.Helper()
	probe := agent.PipeClient(sp.t, name, "", noStart(sp.t))
	deadline := time.Now().Add(waitLimit)
	for time.Now().Before(deadline) {
		select {
		case err := <-sp.done:
			sp.done <- err
			sp.t.Fatalf("ServePipe returned %v before it listened", err)
		default:
		}
		key, err := probe.Get(context.Background(), `C:\probe.db`)
		key.Wipe()
		if !errors.Is(err, agent.ErrNotRunning) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	sp.t.Fatal("ServePipe never listened")
}

func (sp *servedPipe) wait() error {
	sp.t.Helper()
	select {
	case err := <-sp.done:
		sp.done <- err
		return err
	case <-time.After(waitLimit):
		sp.t.Fatal("ServePipe did not return")
		return nil
	}
}

func (sp *servedPipe) assertServing() {
	sp.t.Helper()
	select {
	case err := <-sp.done:
		sp.done <- err
		sp.t.Fatalf("ServePipe returned %v, want it still serving", err)
	default:
	}
}

// openPipe opens name as a plain client, outside the agent's client.
func openPipe(t *testing.T, name string) windows.Handle {
	t.Helper()
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	return h
}

func TestPipeNameIsThePrefixAndTheUserSID(t *testing.T) {
	got, err := agent.PipeName()
	if err != nil {
		t.Fatalf("PipeName: %v", err)
	}
	if want := `\\.\pipe\save_pwd-agent-` + currentUserSID(t).String(); got != want {
		t.Fatalf("PipeName = %q, want %q", got, want)
	}
}

func TestPipeRoundTrip(t *testing.T) {
	name := testPipeName()
	sp := startServe(t, name, "")
	c := agent.PipeClient(t, name, "", noStart(t))
	ctx := context.Background()
	keyA, keyB := newKey(t, 0x11), newKey(t, 0x22)

	if err := c.Put(ctx, vaultA, keyA, 15*time.Minute, 8*time.Hour); err != nil {
		t.Fatalf("Put(A): %v", err)
	}
	if err := c.Put(ctx, vaultB, keyB, 15*time.Minute, 8*time.Hour); err != nil {
		t.Fatalf("Put(B): %v", err)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x11}, 32))
	if err := c.Forget(ctx, vaultA); err != nil {
		t.Fatalf("Forget(A): %v", err)
	}
	if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNoKey) {
		t.Fatalf("Get(A) after Forget = %v, want ErrNoKey", err)
	}
	sp.assertServing()
	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := sp.wait(); err != nil {
		t.Fatalf("ServePipe after Lock = %v, want nil", err)
	}
}

func TestSecondServeOnTheSameNameFails(t *testing.T) {
	name := testPipeName()
	first := startServe(t, name, "")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := agent.ServePipe(ctx, name, ""); err == nil {
		t.Fatal("a second ServePipe on a taken name returned nil, want an error")
	}
	if ctx.Err() != nil {
		t.Fatal("the second ServePipe ran until its deadline instead of failing")
	}

	first.assertServing()
	c := agent.PipeClient(t, name, "", noStart(t))
	if err := c.Put(context.Background(), vaultA, newKey(t, 0x33), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put to the first agent: %v", err)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x33}, 32))
}

func TestPipeSecurityDescriptorGrantsOnlyTheUser(t *testing.T) {
	name := testPipeName()
	startServe(t, name, "")
	h := openPipe(t, name)
	defer func() { _ = windows.CloseHandle(h) }()

	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo: %v", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("security descriptor control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("the pipe's DACL is not protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL: %v", err)
	}
	if dacl == nil {
		t.Fatal("the pipe has a NULL DACL, which grants everyone")
	}
	if dacl.AceCount != 1 {
		t.Fatalf("the pipe's DACL has %d ACEs, want exactly 1", dacl.AceCount)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatalf("GetAce: %v", err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		t.Fatalf("ACE type = %d, want ACCESS_ALLOWED", ace.Header.AceType)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !windows.EqualSid(sid, currentUserSID(t)) {
		t.Fatalf("the ACE grants %s, want the current user %s", sid, currentUserSID(t))
	}
}

func TestPipeClientRefusesAServerOfAnotherUser(t *testing.T) {
	name := testPipeName()
	sp := startServe(t, name, "")
	good := agent.PipeClient(t, name, "", noStart(t))
	bad := agent.PipeClient(t, name, localSystem, noStart(t))
	ctx := context.Background()
	key := bytes.Repeat([]byte{0x44}, 32)
	if err := good.Put(ctx, vaultA, newKey(t, 0x44), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put: %v", err)
	}

	if err := bad.Put(ctx, vaultA, newKey(t, 0x55), time.Minute, time.Hour); !errors.Is(err, agent.ErrPeer) {
		t.Fatalf("Put = %v, want ErrPeer", err)
	}
	if got, err := bad.Get(ctx, vaultA); !errors.Is(err, agent.ErrPeer) || len(got.Bytes()) != 0 {
		t.Fatalf("Get = (%d bytes, %v), want ErrPeer and no key", len(got.Bytes()), err)
	}
	if err := bad.Forget(ctx, vaultA); !errors.Is(err, agent.ErrPeer) {
		t.Fatalf("Forget = %v, want ErrPeer", err)
	}
	if err := bad.Lock(ctx); !errors.Is(err, agent.ErrPeer) {
		t.Fatalf("Lock = %v, want ErrPeer", err)
	}

	// None of the refused requests reached the agent: the key is the first
	// one, it was not forgotten, and the agent was not locked.
	sp.assertServing()
	assertGetsKey(t, good, vaultA, key)
}

func TestPipeServerClosesAClientOfAnotherUserUnanswered(t *testing.T) {
	name := testPipeName()
	sp := startServe(t, name, localSystem)
	c := agent.PipeClient(t, name, "", noStart(t))

	got, err := c.Get(context.Background(), vaultA)
	if err == nil || errors.Is(err, agent.ErrNoKey) || len(got.Bytes()) != 0 {
		t.Fatalf("Get = (%d bytes, %v), want a transport error and no key", len(got.Bytes()), err)
	}
	sp.assertServing()
}

func TestPipeClientWithNoListener(t *testing.T) {
	c := agent.PipeClient(t, testPipeName(), "", noStart(t))
	ctx := context.Background()

	began := time.Now()
	if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("Get = %v, want ErrNotRunning", err)
	}
	if elapsed := time.Since(began); elapsed > time.Second {
		t.Fatalf("Get took %v, want under 1s", elapsed)
	}
	if err := c.Forget(ctx, vaultA); err != nil {
		t.Fatalf("Forget = %v, want nil", err)
	}
	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock = %v, want nil", err)
	}
}

// busyPipe listens on a new name and lets a plain client take its only
// instance, so the next client finds every instance busy.
func busyPipe(t *testing.T) (string, net.Listener) {
	t.Helper()
	name := testPipeName()
	lis, err := agent.ListenPipe(name)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	occupant := openPipe(t, name)
	t.Cleanup(func() { _ = windows.CloseHandle(occupant) })
	return name, lis
}

func TestDialRetriesABusyPipe(t *testing.T) {
	name, lis := busyPipe(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		// Accepting the occupant makes the listener open the next instance.
		time.Sleep(100 * time.Millisecond)
		conn, err := lis.Accept()
		if err != nil {
			t.Errorf("Accept: %v", err)
		}
		accepted <- conn
	}()

	conn, err := agent.DialPipe(context.Background(), name)
	if err != nil {
		t.Fatalf("DialPipe = %v, want a connection once an instance frees up", err)
	}
	_ = conn.Close()
	if c := <-accepted; c != nil {
		_ = c.Close()
	}
}

func TestDialGivesUpOnAPipeThatStaysBusy(t *testing.T) {
	name, _ := busyPipe(t)

	began := time.Now()
	conn, err := agent.DialPipe(context.Background(), name)
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialPipe connected to a pipe with no free instance")
	}
	if errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("DialPipe = %v, want a busy error, not ErrNotRunning", err)
	}
	if elapsed := time.Since(began); elapsed > time.Second {
		t.Fatalf("DialPipe took %v to give up, want under 1s", elapsed)
	}
}

// agentProcess finds the process serving name and opens it, so the test
// can wait for it to exit; the test's end terminates it if it still runs.
func agentProcess(t *testing.T, name string) windows.Handle {
	t.Helper()
	h := openPipe(t, name)
	var pid uint32
	err := windows.GetNamedPipeServerProcessId(h, &pid)
	_ = windows.CloseHandle(h)
	if err != nil {
		t.Fatalf("GetNamedPipeServerProcessId: %v", err)
	}
	if pid == uint32(os.Getpid()) {
		t.Fatal("the agent runs inside the test process, want a detached process")
	}
	p, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("open the agent process: %v", err)
	}
	t.Cleanup(func() {
		if ev, _ := windows.WaitForSingleObject(p, 0); ev == uint32(windows.WAIT_TIMEOUT) {
			_ = windows.TerminateProcess(p, 1)
		}
		_ = windows.CloseHandle(p)
	})
	return p
}

func TestPutStartsADetachedAgent(t *testing.T) {
	name := testPipeName()
	t.Setenv(helperPipeEnv, name)
	env := agent.Env{Executable: os.Executable, LookupEnv: os.LookupEnv, ConfigDir: os.UserConfigDir}
	c := agent.PipeClient(t, name, "", agent.DetachedStart(env))
	ctx := context.Background()
	// Whatever fails below, no agent outlives the test.
	t.Cleanup(func() { _ = c.Lock(ctx) })

	if err := c.Put(ctx, vaultA, newKey(t, 0x66), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put with no agent running: %v", err)
	}
	proc := agentProcess(t, name)
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x66}, 32))

	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	ev, err := windows.WaitForSingleObject(proc, uint32(waitLimit.Milliseconds()))
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("the agent did not exit after Lock (wait = %d, %v)", ev, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(proc, &code); err != nil {
		t.Fatalf("GetExitCodeProcess: %v", err)
	}
	if code != 0 {
		t.Fatalf("the agent exited with %d, want 0", code)
	}
}

func TestPipeAgentHandsKeysOnlyToItsOwnExecutable(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other-program.exe")
	if err := os.WriteFile(other, []byte("not save_pwd"), 0o700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		pinned  string
		wantKey bool
	}{
		// The test binary is both the agent and the client here.
		{name: "a client running the agent's executable", pinned: self, wantKey: true},
		{name: "a client running another executable", pinned: other},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := testPipeName()
			startServeFunc(t, name, func(ctx context.Context) error { return agent.ServePipePinnedTo(ctx, name, tt.pinned) })
			c := agent.PipeClient(t, name, "", noStart(t))
			ctx := context.Background()
			key := newKey(t, 0x5a)
			if err := c.Put(ctx, vaultA, key, 15*time.Minute, 8*time.Hour); err != nil {
				t.Fatalf("Put: %v", err)
			}

			got, err := c.Get(ctx, vaultA)

			if tt.wantKey && (err != nil || !bytes.Equal(got.Bytes(), key.Bytes())) {
				t.Fatalf("Get = (%x, %v), want the key", got.Bytes(), err)
			}
			if !tt.wantKey && (!errors.Is(err, agent.ErrNoKey) || len(got.Bytes()) != 0) {
				t.Fatalf("Get = (%d bytes, %v), want ErrNoKey", len(got.Bytes()), err)
			}
			if err := c.Lock(ctx); err != nil {
				t.Fatalf("Lock: %v", err)
			}
		})
	}
}
