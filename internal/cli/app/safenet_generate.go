package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

const (
	lostGenerationAttempts = 3
	lostGenerationTimeout  = 20 * time.Second
)

// lostGenerationRetryDelay separates the reads because a tested Fusion failed
// the first one after a lost response and answered the next. Tests shorten it.
var lostGenerationRetryDelay = time.Second

// checkLostGeneration looks for a key that a Fusion created even though the
// response to the generation command never arrived. It closes the target,
// reads the slot metadata on a new connection, and returns a clear error if
// the key is there. Otherwise it returns the generation error unchanged.
func (s *MutationService) checkLostGeneration(ctx context.Context, target *ResolvedTarget, request KeyGenerateRequest, generateErr error) error {
	var mutation *adapters.SlotMutationError
	if fusionAdapter(target.Runtime) == nil || !errors.As(generateErr, &mutation) || mutation.Stage != adapters.StageGenerateKey ||
		errors.Is(generateErr, iso7816.ErrNotTransmitted) || errors.Is(ctx.Err(), context.Canceled) {
		return generateErr
	}
	if _, answered := iso7816.StatusWordFromError(generateErr); answered {
		return generateErr
	}
	_ = target.Close()

	// The lost response may have used up the command's own deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lostGenerationTimeout)
	defer cancel()
	global := request.Global
	global.Reader = target.Summary.Reader
	for attempt := range lostGenerationAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return generateErr
			case <-time.After(lostGenerationRetryDelay):
			}
		}
		generated, err := s.hasGeneratedKey(ctx, global, request)
		if err != nil {
			continue
		}
		if !generated {
			return generateErr
		}
		return newCLIError("partial-failure",
			fmt.Sprintf("the card's response was lost, and slot %s now holds a generated %s key whose public key is not on the card", SlotName(request.Slot), request.AlgorithmName),
			fmt.Sprintf("if the slot was empty before, delete the key with piv key delete %s; otherwise this may still be the previous key. Another attempt with this reader and host may fail the same way", SlotHex(request.Slot)),
			7, generateErr)
	}
	return generateErr
}

func (s *MutationService) hasGeneratedKey(ctx context.Context, global GlobalOptions, request KeyGenerateRequest) (generated bool, err error) {
	target, err := s.targets.Resolve(ctx, global)
	if err != nil {
		return false, err
	}
	defer func() { _ = target.Close() }()
	err = target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		adapter := fusionAdapter(runtime)
		if adapter == nil {
			return adapters.ErrUnsupportedToken
		}
		generated, err = adapter.FusionHasGeneratedKey(runtime.Session, request.Slot, request.Algorithm)
		return err
	})
	return generated, err
}
