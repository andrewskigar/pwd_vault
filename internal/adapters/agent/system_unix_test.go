//go:build linux || darwin || freebsd

package agent_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

// shortTempDir is a new directory with a short path: a socket's path must
// fit in sun_path, which is 104 bytes on darwin and freebsd.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sp")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// testEnv is an Env whose environment holds only vars and whose ConfigDir
// is configDir ("" for one that fails, so a test proves it is not used).
func testEnv(vars map[string]string, configDir string) agent.Env {
	return agent.Env{
		Executable: os.Executable,
		LookupEnv: func(key string) (string, bool) {
			v, ok := vars[key]
			return v, ok
		},
		ConfigDir: func() (string, error) {
			if configDir == "" {
				return "", errors.New("this test has no config directory")
			}
			return configDir, nil
		},
	}
}

// runtimeDirEnv is an Env whose XDG_RUNTIME_DIR is a new directory, which
// it returns with the agent's directory and socket inside it.
func runtimeDirEnv(t *testing.T) (env agent.Env, dir, sock string) {
	t.Helper()
	runtime := shortTempDir(t)
	dir = filepath.Join(runtime, "save_pwd")
	return testEnv(map[string]string{"XDG_RUNTIME_DIR": runtime}, ""), dir, filepath.Join(dir, "agent.sock")
}

func refuseStart(t *testing.T) func(context.Context) error {
	return func(context.Context) error {
		t.Error("Start called")
		return errors.New("this test starts no agent")
	}
}

// ownClient is the client of env's agent that trusts the current user and
// starts no agent.
func ownClient(t *testing.T, env agent.Env) *agent.Client {
	return agent.ClientAs(t, env, os.Getuid(), refuseStart(t))
}

// servedSocket is an agent's Serve running in a goroutine.
type servedSocket struct {
	t    *testing.T
	done chan error
}

// serveInBackground runs serve until the test ends, and waits until
// something answers on env's socket.
func serveInBackground(t *testing.T, env agent.Env, serve func(ctx context.Context) error) *servedSocket {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ss := &servedSocket{t: t, done: make(chan error, 1)}
	go func() { ss.done <- serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-ss.done:
			if err != nil {
				t.Errorf("Serve = %v, want nil", err)
			}
		case <-time.After(waitLimit):
			t.Error("Serve did not return after the test")
		}
	})
	ss.waitListening(env)
	return ss
}

func serveEnv(env agent.Env) func(context.Context) error {
	return func(ctx context.Context) error { return agent.Serve(ctx, env) }
}

// waitListening polls with a harmless Get until something answers.
func (ss *servedSocket) waitListening(env agent.Env) {
	ss.t.Helper()
	probe := ownClient(ss.t, env)
	deadline := time.Now().Add(waitLimit)
	for time.Now().Before(deadline) {
		select {
		case err := <-ss.done:
			ss.done <- err
			ss.t.Fatalf("Serve returned %v before it listened", err)
		default:
		}
		key, err := probe.Get(context.Background(), "/probe.db")
		key.Wipe()
		if !errors.Is(err, agent.ErrNotRunning) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	ss.t.Fatal("Serve never listened")
}

func (ss *servedSocket) wait() error {
	ss.t.Helper()
	select {
	case err := <-ss.done:
		ss.done <- err
		return err
	case <-time.After(waitLimit):
		ss.t.Fatal("Serve did not return")
		return nil
	}
}

func (ss *servedSocket) assertServing() {
	ss.t.Helper()
	select {
	case err := <-ss.done:
		ss.done <- err
		ss.t.Fatalf("Serve returned %v, want it still serving", err)
	default:
	}
}

func assertMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %#o, want %#o", path, got, want)
	}
}

func assertNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s exists (lstat = %v), want no file", path, err)
	}
}

// staleSocket leaves a socket file at path that nothing listens on.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	lis, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("listen on %s: %v", path, err)
	}
	lis.SetUnlinkOnClose(false)
	if err := lis.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Type() != fs.ModeSocket {
		t.Fatalf("no stale socket at %s (lstat = %v)", path, err)
	}
}

func TestSocketPathSelection(t *testing.T) {
	const config = "/home/me/.config"
	tests := []struct {
		name string
		vars map[string]string
		want string
	}{
		{"runtime dir", map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}, "/run/user/1000/save_pwd/agent.sock"},
		{"no runtime dir", map[string]string{}, "/home/me/.config/save_pwd/agent.sock"},
		{"empty runtime dir", map[string]string{"XDG_RUNTIME_DIR": ""}, "/home/me/.config/save_pwd/agent.sock"},
		{"relative runtime dir", map[string]string{"XDG_RUNTIME_DIR": "run/user/1000"}, "/home/me/.config/save_pwd/agent.sock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := agent.SocketPath(testEnv(tt.vars, config))
			if err != nil {
				t.Fatalf("SocketPath: %v", err)
			}
			if got != tt.want {
				t.Fatalf("SocketPath = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServeAndClientMeetAtTheSelectedPath(t *testing.T) {
	tests := []struct {
		name string
		// env returns the Env and the socket it must lead to.
		env func(t *testing.T) (agent.Env, string)
	}{
		{"runtime dir", func(t *testing.T) (agent.Env, string) {
			env, _, sock := runtimeDirEnv(t)
			return env, sock
		}},
		{"no runtime dir", func(t *testing.T) (agent.Env, string) {
			config := shortTempDir(t)
			return testEnv(map[string]string{}, config), filepath.Join(config, "save_pwd", "agent.sock")
		}},
		{"relative runtime dir", func(t *testing.T) (agent.Env, string) {
			config := shortTempDir(t)
			return testEnv(map[string]string{"XDG_RUNTIME_DIR": "run"}, config), filepath.Join(config, "save_pwd", "agent.sock")
		}},
		{"missing config dir", func(t *testing.T) (agent.Env, string) {
			config := filepath.Join(shortTempDir(t), "cfg")
			return testEnv(map[string]string{}, config), filepath.Join(config, "save_pwd", "agent.sock")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, sock := tt.env(t)
			ss := serveInBackground(t, env, serveEnv(env))

			info, err := os.Lstat(sock)
			if err != nil || info.Mode().Type() != fs.ModeSocket {
				t.Fatalf("no socket at %s while serving (lstat = %v)", sock, err)
			}
			c := agent.SystemClient(env)
			if _, err := c.Get(context.Background(), vaultA); !errors.Is(err, agent.ErrNoKey) {
				t.Fatalf("SystemClient Get = %v, want ErrNoKey from the running agent", err)
			}
			if err := c.Lock(context.Background()); err != nil {
				t.Fatalf("Lock: %v", err)
			}
			if err := ss.wait(); err != nil {
				t.Fatalf("Serve after Lock = %v, want nil", err)
			}
		})
	}
}

// The umask is process-wide, which is safe because the agent tests do not
// run in parallel.
func TestServeCreatesOwnerOnlyDirectoryAndSocket(t *testing.T) {
	for _, umask := range []int{0, 0o022, 0o277} {
		t.Run(strconv.FormatInt(int64(umask), 8), func(t *testing.T) {
			env, dir, sock := runtimeDirEnv(t)
			previous := syscall.Umask(umask)
			t.Cleanup(func() { syscall.Umask(previous) })

			serveInBackground(t, env, serveEnv(env))

			assertMode(t, dir, 0o700)
			assertMode(t, sock, 0o600)
		})
	}
}

func TestServeAndClientRefuseAnExposedDirectory(t *testing.T) {
	for _, mode := range []fs.FileMode{0o755, 0o770, 0o701} {
		t.Run(strconv.FormatInt(int64(mode), 8), func(t *testing.T) {
			env, dir, sock := runtimeDirEnv(t)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			if err := agent.Serve(ctx, env); err == nil {
				t.Fatal("Serve in an exposed directory returned nil, want an error")
			}
			assertNoFile(t, sock)
			assertMode(t, dir, mode)

			c := ownClient(t, env)
			if err := c.Put(ctx, vaultA, newKey(t, 0x11), time.Minute, time.Hour); err == nil || errors.Is(err, agent.ErrNotRunning) {
				t.Fatalf("Put = %v, want an error about the directory", err)
			}
			if got, err := c.Get(ctx, vaultA); err == nil || errors.Is(err, agent.ErrNotRunning) || len(got.Bytes()) != 0 {
				t.Fatalf("Get = (%d bytes, %v), want an error about the directory", len(got.Bytes()), err)
			}
			if err := c.Lock(ctx); err == nil {
				t.Fatal("Lock = nil, want an error about the directory")
			}
			assertNoFile(t, sock)
		})
	}
}

func TestClientDoesNotDialASocketInAnExposedDirectory(t *testing.T) {
	env, dir, sock := runtimeDirEnv(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	squatter, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	defer squatter.Close()
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}

	if _, err := ownClient(t, env).Get(context.Background(), vaultA); err == nil {
		t.Fatal("Get through an exposed directory returned no error")
	}
	// Get has returned, so a connection it made would already be queued.
	if err := squatter.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := squatter.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("the client connected to a socket in an exposed directory")
	}
}

func TestServeAndClientRefuseADirectoryOfAnotherOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("giving a directory to another owner needs root")
	}
	env, dir, sock := runtimeDirEnv(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := agent.Serve(ctx, env); err == nil {
		t.Fatal("Serve in a directory of another owner returned nil, want an error")
	}
	assertNoFile(t, sock)
	if _, err := ownClient(t, env).Get(ctx, vaultA); err == nil || errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("Get = %v, want an error about the directory", err)
	}
}

func TestServeReplacesAStaleSocket(t *testing.T) {
	env, _, sock := runtimeDirEnv(t)
	staleSocket(t, sock)

	serveInBackground(t, env, serveEnv(env))

	c := ownClient(t, env)
	if err := c.Put(context.Background(), vaultA, newKey(t, 0x22), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put: %v", err)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x22}, 32))
}

func TestSecondServeFailsAndTheFirstKeepsServing(t *testing.T) {
	env, _, sock := runtimeDirEnv(t)
	first := serveInBackground(t, env, serveEnv(env))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := agent.Serve(ctx, env); err == nil {
		t.Fatal("a second Serve on a live socket returned nil, want an error")
	}
	if ctx.Err() != nil {
		t.Fatal("the second Serve ran until its deadline instead of failing")
	}

	first.assertServing()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("the first agent's socket is gone: %v", err)
	}
	c := ownClient(t, env)
	if err := c.Put(context.Background(), vaultA, newKey(t, 0x33), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put to the first agent: %v", err)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x33}, 32))
}

func TestSocketRoundTrip(t *testing.T) {
	env, _, sock := runtimeDirEnv(t)
	ss := serveInBackground(t, env, serveEnv(env))
	c := ownClient(t, env)
	ctx := context.Background()

	if err := c.Put(ctx, vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour); err != nil {
		t.Fatalf("Put(A): %v", err)
	}
	if err := c.Put(ctx, vaultB, newKey(t, 0x22), 15*time.Minute, 8*time.Hour); err != nil {
		t.Fatalf("Put(B): %v", err)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x11}, 32))
	if err := c.Forget(ctx, vaultA); err != nil {
		t.Fatalf("Forget(A): %v", err)
	}
	if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNoKey) {
		t.Fatalf("Get(A) after Forget = %v, want ErrNoKey", err)
	}
	assertGetsKey(t, c, vaultB, bytes.Repeat([]byte{0x22}, 32))
	ss.assertServing()
	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := ss.wait(); err != nil {
		t.Fatalf("Serve after Lock = %v, want nil", err)
	}
	assertNoFile(t, sock)
}

func TestSocketClientRefusesAServerOfAnotherUser(t *testing.T) {
	env, _, _ := runtimeDirEnv(t)
	ss := serveInBackground(t, env, serveEnv(env))
	good := ownClient(t, env)
	bad := agent.ClientAs(t, env, os.Getuid()+1, refuseStart(t))
	ctx := context.Background()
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
	ss.assertServing()
	assertGetsKey(t, good, vaultA, bytes.Repeat([]byte{0x44}, 32))
}

func TestSocketServerClosesAClientOfAnotherUserUnanswered(t *testing.T) {
	env, _, _ := runtimeDirEnv(t)
	ss := serveInBackground(t, env, func(ctx context.Context) error {
		return agent.ServeAs(ctx, env, os.Getuid()+1)
	})

	got, err := ownClient(t, env).Get(context.Background(), vaultA)
	if err == nil || errors.Is(err, agent.ErrNoKey) || len(got.Bytes()) != 0 {
		t.Fatalf("Get = (%d bytes, %v), want a transport error and no key", len(got.Bytes()), err)
	}
	ss.assertServing()
}

func TestSocketClientWithNoListener(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir, sock string)
	}{
		{"no directory", func(*testing.T, string, string) {}},
		{"empty directory", func(t *testing.T, dir, _ string) {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"stale socket", func(t *testing.T, _, sock string) { staleSocket(t, sock) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, dir, sock := runtimeDirEnv(t)
			tt.setup(t, dir, sock)
			c := agent.SystemClient(env)
			ctx := context.Background()

			if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNotRunning) {
				t.Fatalf("Get = %v, want ErrNotRunning", err)
			}
			if err := c.Forget(ctx, vaultA); err != nil {
				t.Fatalf("Forget = %v, want nil", err)
			}
			if err := c.Lock(ctx); err != nil {
				t.Fatalf("Lock = %v, want nil", err)
			}
		})
	}
}

// waitExit reaps the process pid, a child of the test process that was
// released, and returns its exit status. The test's end kills it if it
// still runs.
func waitExit(t *testing.T, pid int) (syscall.WaitStatus, bool) {
	t.Helper()
	exited := make(chan syscall.WaitStatus, 1)
	go func() {
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err == nil {
			exited <- ws
		}
		close(exited)
	}()
	select {
	case ws, ok := <-exited:
		return ws, ok
	case <-time.After(waitLimit):
		_ = syscall.Kill(pid, syscall.SIGKILL)
		return 0, false
	}
}

func TestPutStartsADetachedAgent(t *testing.T) {
	// This process is the client of a separate agent process here.
	agent.MakeDumpable(t)
	runtime := shortTempDir(t)
	sock := filepath.Join(runtime, "save_pwd", "agent.sock")
	pidFile := filepath.Join(shortTempDir(t), "pid")
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	t.Setenv(helperPIDEnv, pidFile)
	env := agent.Env{Executable: os.Executable, LookupEnv: os.LookupEnv, ConfigDir: os.UserConfigDir}
	c := agent.SystemClient(env)
	ctx := context.Background()
	// Whatever fails below, no agent outlives the test.
	t.Cleanup(func() { _ = c.Lock(ctx) })

	if err := c.Put(ctx, vaultA, newKey(t, 0x66), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put with no agent running: %v", err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the started agent wrote no pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid == os.Getpid() {
		t.Fatalf("agent pid %q, want a process other than the test", raw)
	}
	assertGetsKey(t, c, vaultA, bytes.Repeat([]byte{0x66}, 32))

	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	ws, ok := waitExit(t, pid)
	if !ok {
		t.Fatal("the agent did not exit after Lock")
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("the agent ended with status %v, want exit 0", ws)
	}
	assertNoFile(t, sock)
}

func TestAgentHandsKeysOnlyToItsOwnExecutable(t *testing.T) {
	other := filepath.Join(shortTempDir(t), "other-program")
	if err := os.WriteFile(other, []byte("not save_pwd"), 0o700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		exe     func() (string, error)
		wantKey bool
	}{
		// The test binary is both the agent and the client here.
		{name: "a client running the agent's executable", exe: os.Executable, wantKey: true},
		{name: "a client running another executable", exe: func() (string, error) { return other, nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, _, _ := runtimeDirEnv(t)
			env.Executable = tt.exe
			serveInBackground(t, env, serveEnv(env))
			c := ownClient(t, env)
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
			// lock is not pinned, so any same-user program can still end it.
			if err := c.Lock(ctx); err != nil {
				t.Fatalf("Lock: %v", err)
			}
		})
	}
}
