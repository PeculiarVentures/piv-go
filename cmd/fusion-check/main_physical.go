package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"golang.org/x/term"
)

type stopMarker struct{ path string }

var errPreviouslyStopped = errors.New("physical run is active or stopped")

func reservePhysicalRun(serial []byte, stderr io.Writer) (*stopMarker, string) {
	configDir, err := os.UserConfigDir()
	if err == nil {
		var marker *stopMarker
		marker, err = acquireStopMarker(configDir, serial)
		if err == nil {
			return marker, ""
		}
	}
	if errors.Is(err, errPreviouslyStopped) {
		fmt.Fprintln(stderr, "A persistent stop marker exists for this serial. Physical writes are blocked.")
	} else {
		fmt.Fprintln(stderr, "Could not persist the physical stop marker. Physical writes are blocked.")
	}
	return nil, "STOP_MARKER"
}

func acquireStopMarker(configDir string, serial []byte) (*stopMarker, error) {
	dir := filepath.Join(configDir, "fusion-check", "stops")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := sha256.Sum256(serial)
	path := filepath.Join(dir, hex.EncodeToString(key[:])+".stop")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, errPreviouslyStopped
	}
	if err != nil {
		return nil, err
	}
	_, writeErr := io.WriteString(file, "Physical Fusion qualification is active or stopped.\n")
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return nil, err
	}
	// Persist both the marker and any directory entries created for it before
	// the caller can open a card connection.
	for _, entry := range []string{dir, filepath.Dir(dir), configDir, filepath.Dir(configDir)} {
		if err := syncDirectory(entry); err != nil {
			return nil, err
		}
	}
	return &stopMarker{path: path}, nil
}

func (m *stopMarker) release() error {
	if err := os.Remove(m.path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(m.path))
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		// Windows does not support syncing directory handles through os.File.
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func readPhysicalCredentials(prompt io.Writer) (credentials, error) {
	var cred credentials
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	tty, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return cred, errors.New("Physical write stages require an interactive terminal for hidden credential entry.")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return cred, errors.New("Physical write stages require an interactive terminal for hidden credential entry.")
	}
	read := func(label string) ([]byte, error) {
		if _, err := fmt.Fprint(prompt, label); err != nil {
			return nil, err
		}
		secret, err := term.ReadPassword(fd)
		fmt.Fprintln(prompt)
		return secret, err
	}
	encoded, err := read("Current AES-128 management key (32 hex digits) > ")
	defer clear(encoded)
	if err != nil || len(encoded) != 32 {
		return cred, errors.New("Enter the current AES-128 management key as 32 hexadecimal digits.")
	}
	mgm := make([]byte, 16)
	if _, err := hex.Decode(mgm, encoded); err != nil {
		clear(mgm)
		return cred, errors.New("Enter the current AES-128 management key as 32 hexadecimal digits.")
	}
	clear(encoded)
	pin, err := read("Current card PIN > ")
	defer clear(pin)
	if err != nil || len(pin) < 1 || len(pin) > 8 || slices.Contains(pin, 0xff) {
		clear(mgm)
		return cred, errors.New("Enter the current card PIN as a value from one to eight bytes.")
	}
	return credentials{MGM: mgm, PIN: string(pin)}, nil
}
