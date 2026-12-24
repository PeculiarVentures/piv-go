//go:build !windows && (!cgo || (!darwin && !linux))

package main

func listPCSCReaders() ([]string, error)         { return nil, errPCSCUnavailable }
func physicalBackend(_ string) (*backend, error) { return nil, errPCSCUnavailable }
