package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionGenerationProbeAttempts = 3
	fusionGenerationProbeTimeout  = 20 * time.Second
)

// A Fusion that stopped responding after GENERATE needed a second fresh
// connection before it responded to reads. Tests shorten the interval.
var fusionGenerationProbeDelay = time.Second

func (s *MutationService) checkIncompleteFusionGeneration(ctx context.Context, target *ResolvedTarget, request KeyGenerateRequest, serial []byte, generateErr error) error {
	var mutation *adapters.SlotMutationError
	if ctx.Err() != nil || errors.Is(generateErr, context.Canceled) ||
		!errors.As(generateErr, &mutation) || mutation.Stage != adapters.StageGenerateKey ||
		!mutation.PrivateKeyMayHaveChanged || errors.Is(mutation.Err, iso7816.ErrNotTransmitted) {
		return generateErr
	}
	if _, rejected := piv.CommandResponseStatus(mutation.Err); rejected {
		return generateErr
	}
	hint := fmt.Sprintf("inspect with piv slot show %s on the same reader before running another mutation", SlotHex(request.Slot))
	if err := target.Close(); err != nil {
		message := fmt.Sprintf("key generation in slot %s could not be confirmed. Closing the original card connection failed, so read-only inspection was skipped", SlotName(request.Slot))
		return newCLIError("partial-failure", message, hint, 7, errors.Join(generateErr, err))
	}
	if len(serial) == 0 {
		return generateErr
	}

	ctx, cancel := context.WithTimeout(ctx, fusionGenerationProbeTimeout)
	defer cancel()
	options := request.Global
	options.Reader = target.Summary.Reader
	options.Trace = TraceOff
	for attempt := range fusionGenerationProbeAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return generateErr
			case <-time.After(fusionGenerationProbeDelay):
			}
		}
		completed := startTargetJob(ctx, func() (bool, error) {
			return s.inspectIncompleteFusionGeneration(ctx, options, request, serial)
		}, nil)
		select {
		case <-ctx.Done():
			return generateErr
		case result := <-completed:
			if ctx.Err() != nil {
				return generateErr
			}
			if result.err != nil {
				continue
			}
			if !result.value {
				return generateErr
			}
			message := fmt.Sprintf("key generation in slot %s could not be confirmed. The slot reports a generated %s key and both public objects are empty. The key may predate this attempt", SlotName(request.Slot), request.AlgorithmName)
			return newCLIError("partial-failure", message, hint, 7, generateErr)
		}
	}
	return generateErr
}

func (s *MutationService) inspectIncompleteFusionGeneration(ctx context.Context, options GlobalOptions, request KeyGenerateRequest, serial []byte) (bool, error) {
	target, err := s.targets.Resolve(ctx, options)
	if err != nil {
		return false, err
	}
	defer func() { _ = target.Close() }()
	var matched bool
	err = target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		adapter := fusionAdapter(runtime)
		if adapter == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		freshSerial, err := adapter.SerialNumberIfAvailable(runtime.Session)
		if err != nil || !bytes.Equal(serial, freshSerial) {
			return err
		}
		matched, err = adapter.FusionGeneratedSlotPublicObjectsAbsent(ctx, runtime.Session, request.Slot, request.Algorithm)
		return err
	})
	return matched && err == nil, err
}
