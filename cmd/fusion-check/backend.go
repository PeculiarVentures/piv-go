package main

import (
	"context"
	"errors"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

const simulatorModel = "safenet-fusion-4.00"

type backend struct {
	open   openFunc
	close  func() error
	reader string
	info   backendInfo
	cred   credentials
}

type backendInfo struct {
	Name     string `json:"name"`
	Model    string `json:"model,omitempty"`
	Share    string `json:"share,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

var (
	errPCSCUnavailable = errors.New("PC/SC is unavailable in this build")
	errReaderNotFound  = errors.New("the specified PC/SC reader was not found")
)

func simulatorBackend() (*backend, error) {
	device, cred, err := newSimulatorDevice(context.Background())
	if err != nil {
		return nil, err
	}
	return &backend{
		reader: device.Info().ReaderName,
		open:   func() (piv.Card, error) { return device.Connect() },
		close:  func() error { return errors.Join(device.Problems(), device.Close()) },
		info:   backendInfo{Name: "sim", Model: simulatorModel},
		cred:   cred,
	}, nil
}

func newSimulatorDevice(ctx context.Context) (*sim.Device, credentials, error) {
	spec := sim.Spec{Model: simulatorModel}
	kit, err := sim.NewTestCredentials(spec.Model)
	if err != nil {
		return nil, credentials{}, err
	}
	device, err := sim.Create(ctx, store.NewMemory(), "fusion-check", spec, kit)
	if err != nil {
		return nil, credentials{}, err
	}
	return device, credentials{MGM: kit.MGM(), PIN: kit.PIN()}, nil
}
