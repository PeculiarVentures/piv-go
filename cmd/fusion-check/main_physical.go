package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"unicode/utf8"

	"golang.org/x/term"
)

type stopMarker struct {
	path string
	info os.FileInfo
}

var (
	errPreviouslyStopped     = errors.New("physical run is active or stopped")
	errCredentialInterrupted = errors.New("Physical credential entry interrupted.")
	errCredentialTerminal    = errors.New("Physical write stages require an interactive terminal for hidden credential entry.")
	errInvalidMGM            = errors.New("Enter the current AES-128 management key as 32 hexadecimal digits.")
	errInvalidPIN            = errors.New("Enter the current card PIN as one to eight UTF-8 bytes without control characters.")
)

func stopMarkerPath(configDir string, serial []byte) string {
	key := sha256.Sum256(serial)
	return filepath.Join(configDir, "fusion-check", "stops", hex.EncodeToString(key[:])+".stop")
}

func checkStopMarker(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return errPreviouslyStopped
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func acquireStopMarker(path string, syncDir func(string) error) (*stopMarker, error) {
	dir := filepath.Dir(path)
	toolDir := filepath.Dir(dir)
	configDir := filepath.Dir(toolDir)
	if err := ensureConfigDirectory(configDir, syncDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(dir, ".reserve-*")
	if err != nil {
		return nil, err
	}
	pending := file.Name()
	defer func() {
		if pending != "" {
			_ = os.Remove(pending)
		}
	}()
	_, writeErr := io.WriteString(file, "Physical Fusion qualification is active or stopped.\n")
	info, statErr := file.Stat()
	if err := errors.Join(writeErr, statErr, file.Sync(), file.Close()); err != nil {
		return nil, err
	}
	// Publish the prepared marker atomically. A racing process can create the
	// final name first, in which case its marker remains authoritative.
	if err := os.Link(pending, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errPreviouslyStopped
		}
		return nil, err
	}
	marker := &stopMarker{path: path, info: info}
	// Persist the marker and the qualification directories before transmission.
	for _, entry := range []string{dir, toolDir, configDir} {
		if err := syncDir(entry); err != nil {
			return nil, errors.Join(err, marker.release(syncDir))
		}
	}
	if err := os.Remove(pending); err != nil {
		return nil, errors.Join(err, marker.release(syncDir))
	}
	pending = ""
	return marker, nil
}

func printMarkerFailure(stderr io.Writer, path string, err error) {
	if errors.Is(err, errPreviouslyStopped) {
		fmt.Fprintf(stderr, "Physical writes are blocked by the persistent stop marker at %s\n", path)
		return
	}
	fmt.Fprintln(stderr, "Could not persist or check the physical stop marker. Physical writes are blocked.")
	if path != "" && errors.Is(checkStopMarker(path), errPreviouslyStopped) {
		fmt.Fprintf(stderr, "Persistent stop marker at %s\n", path)
	}
}

func ensureConfigDirectory(path string, syncDir func(string) error) error {
	info, err := os.Stat(path)
	if err == nil {
		if info.IsDir() {
			return nil
		}
		return errors.New("configuration path is not a directory")
	}
	parent := filepath.Dir(path)
	if !errors.Is(err, os.ErrNotExist) || parent == path {
		return err
	}
	if err := ensureConfigDirectory(parent, syncDir); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(parent)
}

func (m *stopMarker) checkOwnership() error {
	info, err := os.Lstat(m.path)
	if err != nil {
		return err
	}
	if !os.SameFile(m.info, info) {
		return errPreviouslyStopped
	}
	return nil
}

func (m *stopMarker) release(syncDir func(string) error) error {
	if err := m.checkOwnership(); err != nil {
		return err
	}
	if err := os.Remove(m.path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(m.path))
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

func decodeMGM(encoded []byte) ([]byte, error) {
	if len(encoded) != 32 {
		return nil, errInvalidMGM
	}
	mgm := make([]byte, 16)
	if _, err := hex.Decode(mgm, encoded); err != nil {
		clear(mgm)
		return nil, errInvalidMGM
	}
	return mgm, nil
}

func validPIN(pin string) bool {
	if len(pin) < 1 || len(pin) > 8 || !utf8.ValidString(pin) {
		return false
	}
	for _, r := range pin {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func readPhysicalCredentials(prompt io.Writer, supplied credentials) (cred credentials, err error) {
	if supplied.MGM != nil && supplied.PIN != "" {
		return supplied, nil
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	tty, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return cred, errCredentialTerminal
	}
	defer tty.Close()
	fd := int(tty.Fd())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	state, err := term.MakeRaw(fd)
	if err != nil {
		return cred, errCredentialTerminal
	}
	defer func() {
		if restoreErr := term.Restore(fd, state); restoreErr != nil {
			clear(cred.MGM)
			cred = credentials{}
			err = errCredentialTerminal
		}
		if ctx.Err() != nil {
			clear(cred.MGM)
			cred = credentials{}
			err = errCredentialInterrupted
		}
	}()
	readByte, err := secretByteReader(fd)
	if err != nil {
		return cred, errCredentialTerminal
	}
	var afterCR bool
	read := func(label string, limit int) ([]byte, error) {
		if _, err := fmt.Fprint(prompt, label); err != nil {
			return nil, err
		}
		secret, err := readSecretLine(ctx, readByte, limit, &afterCR)
		fmt.Fprint(prompt, "\r\n")
		return secret, err
	}
	return completeCredentials(supplied, read)
}

func completeCredentials(cred credentials, read func(string, int) ([]byte, error)) (credentials, error) {
	if cred.MGM == nil {
		encoded, err := read("Current AES-128 management key (32 hex digits) > ", 32)
		defer clear(encoded)
		if errors.Is(err, errCredentialInterrupted) {
			return credentials{}, err
		}
		if err != nil {
			return credentials{}, errInvalidMGM
		}
		cred.MGM, err = decodeMGM(encoded)
		if err != nil {
			return credentials{}, err
		}
	}
	if cred.PIN == "" {
		pin, err := read("Current card PIN > ", 8)
		defer clear(pin)
		if errors.Is(err, errCredentialInterrupted) {
			clear(cred.MGM)
			return credentials{}, err
		}
		if err != nil || !validPIN(string(pin)) {
			clear(cred.MGM)
			return credentials{}, errInvalidPIN
		}
		cred.PIN = string(pin)
	}
	return cred, nil
}

func readSecretLine(ctx context.Context, readByte func(context.Context) (byte, error), limit int, afterCR *bool) ([]byte, error) {
	const deleteSequence = "[3~"
	secret := make([]byte, 0, limit)
	var overflow int
	var invalidControl bool
	var deletePart int
	for {
		value, err := readByte(ctx)
		if err != nil {
			return secret, err
		}
		if *afterCR {
			*afterCR = false
			if value == '\n' {
				continue
			}
		}
		if deletePart != 0 {
			if value == deleteSequence[deletePart-1] {
				deletePart++
				if deletePart <= len(deleteSequence) {
					continue
				}
				value = 0x7f
			} else {
				invalidControl = true
			}
			deletePart = 0
		}
		switch value {
		case 0x03:
			return secret, errCredentialInterrupted
		case '\r', '\n':
			*afterCR = value == '\r'
			if overflow != 0 || invalidControl {
				return secret, errors.New("invalid credential input")
			}
			return secret, nil
		case 0x04:
			return secret, io.EOF
		case 0x1b:
			deletePart = 1
		case 0x08, 0x7f:
			if overflow > 0 {
				overflow--
			} else if len(secret) != 0 {
				_, size := utf8.DecodeLastRune(secret)
				clear(secret[len(secret)-size:])
				secret = secret[:len(secret)-size]
			}
		case 0x15:
			clear(secret)
			secret = secret[:0]
			overflow, invalidControl = 0, false
		default:
			if value < 0x20 {
				invalidControl = true
			} else if len(secret) == limit {
				overflow++
			} else {
				secret = append(secret, value)
			}
		}
	}
}
