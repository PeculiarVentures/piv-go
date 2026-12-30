package main

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/piv"
)

var (
	errCardTransport = errors.New("card transport failed")
	errStopMarker    = errors.New("could not reserve the physical stop marker")
)

type testCase struct {
	Stage                             string
	Slot                              piv.Slot
	Alg                               byte
	Algorithm                         string
	Generate, Certificates, ResetSlot bool
	Mode                              string
	StopAfter                         int
}

type credentials struct {
	MGM []byte
	PIN string
	PUK string
}

type emitFunc func(kind string, data any) error
type openFunc func() (piv.Card, error)

type runConfig struct {
	Open            openFunc
	Reader          string
	Serial          []byte
	Cred            credentials
	Emit            emitFunc
	ShowSerial      func([]byte)
	State           *stageState
	BeforeSensitive func() error
}

type result struct {
	Create, Metadata, Public, Signature, Certificate, Cleanup, Empty, Neighbors string
	Agreement                                                                   string
	MGM                                                                         int
	Step                                                                        string
	Failure, Remaining                                                          string
}
