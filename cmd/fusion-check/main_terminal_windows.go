package main

import (
	"context"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var readConsoleInput = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")

// The console input record has a 4-byte header and a 16-byte event union.
// Only KEY_EVENT records carry the key event fields below.
type consoleInputRecord struct {
	eventType, _              uint16
	keyDown                   int32
	repeat, key, _, character uint16
	control                   uint32
}

func secretByteReader(fd int) (func(context.Context) (byte, error), error) {
	handle := windows.Handle(fd)
	var highSurrogate rune
	var data [utf8.UTFMax]byte
	var offset, length, repeat int
	return func(ctx context.Context) (byte, error) {
		for ctx.Err() == nil {
			if repeat > 0 {
				value := data[offset]
				offset++
				if offset == length {
					offset = 0
					repeat--
				}
				return value, nil
			}
			state, err := windows.WaitForSingleObject(handle, 100)
			if err != nil {
				return 0, err
			}
			if state != windows.WAIT_OBJECT_0 {
				continue
			}
			var record consoleInputRecord
			var count uint32
			ok, _, err := readConsoleInput.Call(uintptr(handle), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&count)))
			if ok == 0 {
				return 0, err
			}
			if count == 0 || record.eventType != 1 || record.keyDown == 0 {
				continue
			}
			key := rune(record.character)
			switch {
			case record.key == 'C' && record.control&0x0c != 0:
				key = 0x03
			case record.key == 0x2e:
				key = 0x7f
			case key == 0:
				continue
			case key >= 0xd800 && key < 0xdc00:
				highSurrogate = key
				continue
			case utf16.IsSurrogate(key):
				key = utf16.DecodeRune(highSurrogate, key)
			}
			highSurrogate = 0
			length = utf8.EncodeRune(data[:], key)
			repeat = max(1, int(record.repeat))
		}
		return 0, errCredentialInterrupted
	}, nil
}
