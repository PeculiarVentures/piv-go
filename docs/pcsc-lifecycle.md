# PC/SC transaction and handle lifetime

A successful `Card.Begin` or `Card.BeginContext` gives the caller a transaction.
Call `Card.End` once when finished. The `pcsc.Transaction` helper calls
`End` when its callback returns or panics. If the callback returns an error,
that error takes precedence over an `End` error. A native `End` failure retires
the connection. Close it or release its context, then reconnect before
starting new card work.

## Acquisition cancellation

`Card.BeginContext` accepts a Go context for transaction acquisition.
Cancellation while waiting to use the card returns the context error. Once
acquisition takes ownership of the connection, cancellation also retires the
connection. Call `Close` on that card or `Release` on its PC/SC context, and
open a new connection for later work.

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
retire the affected handles and can return before native cleanup. An active
transaction's owner can still call End. The last operation or transaction on
a retiring card makes it eligible for Disconnect. After all cards disconnect
and outstanding reader listing and connection calls return, the context can
be released. If a connection arrives after Release was requested, its
Disconnect must finish first. If it fails, both the Connect result and the
stored Release result include that error.

A deferred return acknowledges the cleanup request. Later calls to `Close`
or `Release` return the corresponding stored result once available. A blocked
middleware call or a transaction whose owner never calls End can delay
cleanup indefinitely.

The lifecycle tests use fake native handles with controlled completion.
Physical readers, cards, and middleware were outside this verification.
