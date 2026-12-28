//go:build !darwin && !linux && !windows

package main

import "context"

func secretByteReader(_ int) (func(context.Context) (byte, error), error) {
	return nil, errPCSCUnavailable
}
