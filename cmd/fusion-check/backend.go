package main

import (
	"context"
	"errors"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/qualification"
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

type backendInfo = qualification.Backend

var (
	errPCSCUnavailable = errors.New("PC/SC is unavailable in this build")
	errReaderNotFound  = errors.New("the specified PC/SC reader was not found")
)

func simulatorBackend() (*backend, error)      { return simulatorBackendMode(false) }
func simulatorFaultBackend() (*backend, error) { return simulatorBackendMode(true) }
func simulatorBackendMode(fault bool) (*backend, error) {
	device, cred, err := newSimulatorDevice(context.Background())
	if err != nil {
		return nil, err
	}
	source := backendInfo{Name: "sim", Model: simulatorModel}
	if fault {
		source.Fault = "GENERATE:FaultDropAfterCommit"
		if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
			_ = device.Close()
			return nil, err
		}
	}
	return &backend{
		reader: device.Info().ReaderName,
		open:   func() (piv.Card, error) { return device.Connect() },
		close:  func() error { return errors.Join(device.Problems(), device.Close()) },
		info:   source,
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
	return device, credentials{MGM: kit.MGM(), PIN: kit.PIN(), PUK: kit.PUK()}, nil
}
