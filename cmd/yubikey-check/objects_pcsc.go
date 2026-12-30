//go:build windows || (cgo && (darwin || linux))

package main

import (
	"context"
	"io"

	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

// Give the same diagnostics service as "piv diag object list --json" a
// borrowed connection. The real reader name never enters the CLI result.
// The runner retains exclusive ownership of the card until cleanup.
type diagnosticContext struct{ piv.Card }

const localAlias = "YubiKey 5C NFC"

func (d diagnosticContext) NewContext() (app.CardContext, error) { return d, nil }
func (d diagnosticContext) ListReaders() ([]string, error)       { return []string{localAlias}, nil }
func (d diagnosticContext) Release() error                       { return nil }
func (d diagnosticContext) Close() error                         { return nil }
func (d diagnosticContext) Connect(reader string) (piv.Card, error) {
	if reader != localAlias {
		return nil, errPolicy
	}
	return d, nil
}

func (r *runner) listObjects() (app.ObjectListResult, any, error) {
	resolver := app.NewTargetResolver(diagnosticContext{r.wire}, nil, nil, io.Discard)
	diag := app.NewDiagService(resolver, nil, nil)
	// Resolve must finish before the borrowed transport can be used again.
	// The transport itself checks the original context before each exchange.
	response, err := diag.ObjectList(context.WithoutCancel(r.ctx), app.GlobalOptions{
		JSON: true, Reader: localAlias, ReaderOrigin: "qualification", Adapter: "yubikey", NonInteractive: true,
	})
	if r.stopped != nil {
		return app.ObjectListResult{}, nil, r.stopped
	}
	if err != nil {
		return app.ObjectListResult{}, nil, err
	}
	result, ok := response.Result.(app.ObjectListResult)
	if !ok {
		return app.ObjectListResult{}, nil, errUncertain
	}
	return result, response, nil
}
