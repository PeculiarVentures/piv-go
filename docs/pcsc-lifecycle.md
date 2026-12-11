# PC/SC transaction and handle lifetime

A successful `Card.Begin` or `Card.BeginContext` gives the caller a transaction.
Call `Card.End` once when finished. The `pcsc.Transaction` helper calls
`End` when its callback returns or panics. If the callback returns an error,
that error takes precedence over an `End` error. A native `End` failure retires
the connection. Close it or release its context, then reconnect before
starting new card work.

PC/SC calls on one connection are serialized individually. Goroutines sharing
that connection must coordinate the entire sequence from Begin through End
to keep their APDUs from interleaving. Use the same coordination for calls to
`pcsc.Transaction` and for copies of a `Card`.

PIV callers can share one `piv.ConnectionCoordinator` per connection by
passing it to `piv.NewClientWithCoordinator` for each client. Use the scoped
client from `Client.WithTransaction` for a multi-command sequence or a nested
transaction. Keep management-key authentication and any commands that rely on
it in the same transaction. An empty transaction callback checks liveness
without selecting an applet. Use the same coordinator's `WithExclusive` for
direct lifecycle calls such as closing the card and releasing a context owned by
the connection.
Acquire the coordinator before any locks shared with the card transport.

`SetAPDULogger` can invoke its callback concurrently, including for calls on
different cards. The callback must synchronize shared state and tolerate
interleaved request and response events. It runs outside the card's native
operation reservation and can call other card methods.

## Acquisition cancellation

`Card.BeginContext` accepts a Go context for transaction acquisition.
Cancellation before reservation returns the context error. Cancellation after
reservation and before ownership transfers retires the card. The returned
error then matches both the context error and `ErrCardRetired` through
`errors.Is`. Close that card or release its PC/SC context, then open a new
connection for later work.

A native Begin call can outlive the caller's deadline. The acquisition worker
keeps the card and PC/SC context alive until the native call returns. If it
acquires a transaction after cancellation, it calls native End before
disconnecting the card or releasing the context. The caller can return on
cancellation while the worker is still finishing that cleanup. Cancellation is
local to the acquisition. A successful return transfers ownership to the
caller, and subsequent cancellation leaves the caller responsible for End.
Native calls such as Transmit can still block after a Go deadline.

## Cleanup

Calling `Close` on an idle card completes native Disconnect and reports its
error. Calling `Release` on an idle context completes Disconnect for its
remaining cards, then calls native Release. It reports the errors from those
cleanup calls.

When native calls or transactions are outstanding, `Close` and `Release`
retire the affected handles and can return before native cleanup. Any Begin
or Transmit queued behind another operation matches `ErrCardRetired` when the
card retires. A Transmit rejected before the native call also matches
`iso7816.ErrNotTransmitted` through `errors.Is`. A Transmit already sent returns
its native response or transport error. Check the marker on the error for the
individual frame. An active transaction's owner can still call End. The last
operation or transaction on a retiring card schedules any deferred Disconnect
and can return while cleanup continues.
Native context release follows the outstanding reader listing and connection
calls and the card Disconnect attempts. If a connection arrives after Release
was requested, its Disconnect must finish first. If it fails, both the Connect
result and the context cleanup result include that error.

For `Client.Execute` and operations that automatically split one command into
fragments, the marker means the first frame was rejected before transmission.
When a later fragment or GET RESPONSE is rejected, use `errors.Is` and
`errors.As` to inspect the underlying transport error.

A deferred return acknowledges the cleanup request. Use
`card.WaitClosed(ctx)` for the current card cleanup attempt and
`resource.WaitReleased(ctx)` for context cleanup. A wait started before
cleanup is requested observes the first attempt. The context limits the wait.
A blocked middleware call or a transaction whose owner never calls End can
delay cleanup indefinitely. If ending a late transaction fails, the card
cleanup result includes that error. If the card is cleaned up during context
shutdown, the context cleanup result includes it as well.

For Disconnect, success and `SCARD_E_INVALID_HANDLE` are terminal. The latter
is still reported as an error. After another Disconnect error, the context
retains the retired card. Another Close can retry Disconnect while the context
is live. The retry starts a new attempt for subsequent waiters. Concurrent
requests share any attempt already in progress. Release attempts Disconnect
once for a card with a previously failed attempt and calls native Release
even if one or more Disconnect attempts fail.

Native Release is attempted once because PC/SC Lite can discard the local
context even after a communication error. Once cleanup completes, subsequent
calls to Release or WaitReleased return the original cleanup result.

## Lifecycle errors

Use `errors.Is` to check lifecycle errors, including errors joined with a
native error or marked as rejected before transmission. `ErrCardRetired`
signals that new card operations require a new connection. `ErrContextReleased`
signals that reader listing and connecting require a new context.
`ErrNoTransaction` signals an unmatched End on a live card.

```go
if err := card.BeginContext(ctx); errors.Is(err, pcsc.ErrCardRetired) {
    // Close this connection and open another before starting a transaction.
}
```
