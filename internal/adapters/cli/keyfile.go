package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

const (
	flagKeyFile    = "key-file"
	flagNewKeyFile = "new-key-file"
	flagNoKeyFile  = "no-key-file"
	envKeyFile     = "SAVE_PWD_KEY_FILE"

	// keyFileSize is how many random bytes a key file save_pwd creates
	// holds: 256 bits, as many as the vault key.
	keyFileSize = 32
	// maxKeyFileSize bounds what is read, so pointing --key-file at a huge
	// file fails fast; any existing file up to it can serve as a key file.
	maxKeyFileSize = 1 << 20
)

var errKeyFileEmpty = errors.New("the key file is empty")

// keyFilePath is the key file for master-password unlocks: --key-file, else
// SAVE_PWD_KEY_FILE (empty counts as unset), else none.
func (s *secretSource) keyFilePath() (string, bool) {
	if s.opts.keyFile != "" {
		return s.opts.keyFile, true
	}
	if p, ok := s.lookupEnv(envKeyFile); ok && p != "" {
		return p, true
	}
	return "", false
}

// keyFileDigest reads the key file at path and returns its SHA-256 digest,
// wiping the bytes read; the caller owns and wipes the digest.
func (s *secretSource) keyFileDigest(path string) ([]byte, error) {
	data, err := s.readFile(path)
	defer clear(data)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("read key file %s: %w", path, errKeyFileEmpty)
	}
	sum := sha256.Sum256(data)
	defer clear(sum[:])
	return append([]byte(nil), sum[:]...), nil
}

// keyFileForNewVault returns the digest of the key file at path for a vault
// about to be written (init, passwd --new-key-file). An existing file is
// used as it is; a missing one is created first, owner-only, with
// keyFileSize random bytes, and created reports so, so the command can tell
// the user to keep a copy.
func (s *secretSource) keyFileForNewVault(path string) (digest []byte, created bool, err error) {
	digest, err = s.keyFileDigest(path)
	if err == nil {
		return digest, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	data := make([]byte, keyFileSize)
	defer clear(data)
	if _, err := io.ReadFull(s.random, data); err != nil {
		return nil, false, fmt.Errorf("generate key file: %w", err)
	}
	if err := s.writePrivate(path, data); err != nil {
		return nil, false, fmt.Errorf("create key file: %w", err)
	}
	sum := sha256.Sum256(data)
	defer clear(sum[:])
	return append([]byte(nil), sum[:]...), true, nil
}

// noteCreatedKeyFile tells the user that the vault now depends on a file
// they must not lose.
func noteCreatedKeyFile(w io.Writer, path string) {
	fmt.Fprintf(w, "%s: note: created key file %s; the vault cannot be opened without it, so keep a copy somewhere safe, apart from the vault\n", programName, path)
}

// ReadKeyFile is Deps.ReadFile for main: the file's bytes, refusing one over
// maxKeyFileSize instead of reading it all.
func ReadKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if len(data) > maxKeyFileSize {
		clear(data)
		return nil, fmt.Errorf("%s is larger than %d MiB, too large for a key file", path, maxKeyFileSize>>20)
	}
	return data, nil
}
