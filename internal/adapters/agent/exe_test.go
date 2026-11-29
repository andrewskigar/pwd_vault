//go:build windows || linux || darwin || freebsd

package agent

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunsExecutableComparesFileIdentityNotPathText(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	self := filepath.Join(dir, "save_pwd")
	if err := os.WriteFile(self, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dir, "copy")
	if err := os.WriteFile(copied, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	peerAt := func(path string) func(net.Conn) (string, error) {
		return func(net.Conn) (string, error) { return path, nil }
	}

	tests := []struct {
		name string
		peer string
		want error
	}{
		{name: "the same file", peer: self},
		{name: "another spelling of the same path", peer: filepath.Join(dir, ".", "x", "..", "save_pwd")},
		{name: "a copy with the same bytes", peer: copied, want: errOtherExecutable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runsExecutable(self, peerAt(tt.peer))(nil)
			if !errors.Is(err, tt.want) {
				t.Fatalf("check = %v, want %v", err, tt.want)
			}
		})
	}

	t.Run("an upgrade in place still matches", func(t *testing.T) {
		upgraded := filepath.Join(dir, "upgraded")
		if err := os.WriteFile(upgraded, []byte("new binary"), 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "installed")
		if err := os.WriteFile(target, []byte("old"), 0o700); err != nil {
			t.Fatal(err)
		}
		check := runsExecutable(target, peerAt(target))
		if err := os.Rename(upgraded, target); err != nil {
			t.Fatal(err)
		}
		if err := check(nil); err != nil {
			t.Fatalf("check after upgrade = %v, want nil", err)
		}
	})

	t.Run("an unknown peer gets no key", func(t *testing.T) {
		failing := func(net.Conn) (string, error) { return "", errors.New("no pid") }
		if err := runsExecutable(self, failing)(nil); err == nil || !strings.Contains(err.Error(), "no pid") {
			t.Fatalf("check = %v, want the lookup error", err)
		}
	})

	t.Run("no self or no lookup turns the check off", func(t *testing.T) {
		if runsExecutable("", peerAt(self)) != nil || runsExecutable(self, nil) != nil {
			t.Fatal("want a nil check")
		}
	})
}
