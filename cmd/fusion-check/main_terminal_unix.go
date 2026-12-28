//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"io"
	"time"

	"golang.org/x/sys/unix"
)

func secretByteReader(fd int) (func(context.Context) (byte, error), error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (byte, error) {
		var data [1]byte
		for ctx.Err() == nil {
			n, err := unix.Read(fd, data[:])
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				select {
				case <-ctx.Done():
					return 0, errCredentialInterrupted
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			if err == nil && n == 0 {
				err = io.EOF
			}
			return data[0], err
		}
		return 0, errCredentialInterrupted
	}, nil
}
