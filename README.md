# piv-go

`piv-go` is a Go module and CLI for working with PIV (Personal Identity Verification) smart cards over PC/SC. It provides a layered library for ISO 7816 and PIV operations, vendor-aware adapters for common tokens, and a task-oriented `piv` command-line interface.

The repository is intended for developers and operators who need to inspect tokens, read and manage certificates, verify or rotate credentials, generate keys, and run targeted diagnostics without dropping to raw APDU tooling unless they choose to.

## Hardware qualification

This branch includes [hardware qualification tools](docs/hardware-qualification.md) with a shared evidence format. Follow the [YubiKey 5.7.4](docs/yubikey-hardware-check.md) or [Fusion v4.00](docs/fusion-hardware-check.md) guide for physical checks and offline rehearsal.

## What is included

- Go packages for ISO 7816 APDU/TLV handling, PIV commands, PC/SC transport, emulator flows, and vendor adapters.
- A `piv` CLI for reader discovery, token inspection, certificate and key operations, credential workflows, and diagnostics.
- Built-in vendor adapters for SafeNet/eToken and YubiKey PIV tokens.
- Emulator-backed tests for core library and CLI flows.
- Offline testing with SafeNet Fusion, YubiKey NEO, YubiKey 4.2.8, and YubiKey 5C NFC profiles in the [PIV emulator](docs/emulator.md).

## Repository layout

- `pcsc/` implements the PC/SC transport layer and isolates direct `scard` calls.
- `iso7816/` implements APDU encoding, response parsing, status handling, and BER-TLV utilities.
- `piv/` implements the PIV protocol client and high-level token operations.
- `adapters/` contains vendor-neutral helpers and vendor-specific adapters.
- `emulator/` contains emulator-backed support used in tests and diagnostics.
- `cmd/piv/` contains the public CLI.

Additional public documentation:

- [docs/architecture.md](docs/architecture.md)
- [docs/public-key-lifecycle.md](docs/public-key-lifecycle.md)
- [docs/safenet-fusion.md](docs/safenet-fusion.md)
- [docs/safenet-fusion-apdu.md](docs/safenet-fusion-apdu.md)
- [docs/CLI.md](docs/CLI.md)
- [docs/signing.md](docs/signing.md)

## Requirements

- Go 1.25 or newer.
- A PC/SC runtime and a compatible reader driver.
- A PIV-capable token for real device operations.

Platform notes:

- macOS: the PC/SC framework is available as part of the operating system.
- Linux: install `pcsc-lite`, the development headers (`libpcsclite-dev` on Debian/Ubuntu), and `pkg-config` before building.
- Windows: install the vendor reader driver and ensure the Smart Card service is enabled.

The transport layer depends on `github.com/ebfe/scard`, so missing PC/SC headers or runtime services will break builds or runtime discovery even if the Go toolchain is installed correctly.

## Build and test

```sh
go build ./...
go test ./...
go vet ./...
```

Run the CLI directly from the module root:

```sh
go run ./cmd/piv --help
```

## CLI quick start

Discover readers and detect whether a token is PIV-ready:

```sh
go run ./cmd/piv devices
```

Inspect the selected token:

```sh
go run ./cmd/piv info --reader "YubiKey 5C NFC"
go run ./cmd/piv slot list --reader "YubiKey 5C NFC"
```

Export public artifacts:

```sh
go run ./cmd/piv cert export auth --reader "YubiKey 5C NFC" --out auth-cert.pem
go run ./cmd/piv key public auth --reader "YubiKey 5C NFC" --out auth-pub.pem
```

Run safe diagnostics before attempting a mutation:

```sh
go run ./cmd/piv doctor --reader "YubiKey 5C NFC" --with-select
```

Use machine-readable output when automating:

```sh
go run ./cmd/piv info --reader "YubiKey 5C NFC" --json
```

See [docs/CLI.md](docs/CLI.md) for the full command map, output conventions, and destructive-operation guidance.

## Library example

```go
package main

import (
    "fmt"
    "log"

    "github.com/PeculiarVentures/piv-go/pcsc"
    "github.com/PeculiarVentures/piv-go/piv"
)

func main() {
    ctx, err := pcsc.NewContext()
    if err != nil {
        log.Fatal(err)
    }
    defer ctx.Release()

    card, err := ctx.Connect("YubiKey 5C NFC")
    if err != nil {
        log.Fatal(err)
    }
    defer card.Close()

    client := piv.NewClient(card)
    if err := client.Select(); err != nil {
        log.Fatal(err)
    }

    certDER, err := client.GetCertificate(piv.SlotAuthentication)
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("authentication certificate is %d bytes\n", len(certDER))
}
```

When building signing flows, prefer resolving key metadata and deriving the authorization policy before calling `Sign(...)`. This keeps `VERIFY PIN` handling explicit at the application layer. The following fragment assumes you already imported `github.com/PeculiarVentures/piv-go/adapters`, resolved an
adapter runtime, prepared the digest, and obtained the PIN value from your own application logic:

```go
// Example fragment: assumes runtime, digest, and pin are already available.
metadata, err := adapters.ResolveKeyMetadata(runtime, piv.SlotSignature)
if err != nil {
    log.Fatal(err)
}

policy := adapters.DeriveSignAuthorization(metadata)
if policy.RequiresPIN() || !policy.IsKnown() {
    if err := runtime.Session.Client.VerifyPIN(pin); err != nil {
        log.Fatal(err)
    }
}

signature, err := runtime.Session.Client.Sign(piv.AlgECCP256, piv.SlotSignature, digest, piv.RSASignHashNone)
if err != nil {
    log.Fatal(err)
}

fmt.Printf("signature length: %d\n", len(signature))
```

In a complete application, resolve `runtime` through the adapter layer after connecting to the card, compute `digest` from the message you want to sign, and source `pin` from your own credential-handling path rather than from a command
line argument.

YubiKey signing reports select explicit model/firmware families, including a
separate YubiKey 6 preview policy for the known `YubiKey 5C NFC - Enhanced PIN`
identity with `6.x.y.alpha.n` or `6.x.y.beta.n` device firmware. The base policy
includes pure Ed25519 and ML-DSA; hardware evidence remains tied to the exact
tested tuple. See [family profiles](docs/signing.md#yubikey-family-profiles)
and [hardware qualification](docs/signing-qualification.md).

## PIV secure messaging

`piv.OpenSecureMessaging` opens SP 800-73-4 Part 2 secure messaging with a card that supports it, with cipher suite 27 (P-256, AES-128) or 2E (P-384, AES-256). The card proves its key with a card verifiable certificate (CVC), and the client checks that CVC against the content signing certificate in the card's Secure Messaging Certificate Signer object (5FC122), whose path it validates to the roots you give it. The returned channel is a `piv.Card`, so a client built on it sends every command encrypted and MAC-protected. Over secure messaging, `VerifyPairingCode` activates the virtual contact interface, which lets a contactless reader do what a contact reader can.

```go
client := piv.NewClient(card)
if err := client.Select(); err != nil {
	return err
}
ch, err := piv.OpenSecureMessaging(card, piv.SecureMessagingOptions{Roots: orgRoots})
if err != nil {
	return err // the card's CVC does not chain to orgRoots, or key establishment failed
}
sm := piv.NewClient(ch)
if err := sm.VerifyPairingCode("12345678"); err != nil {
	return err
}
if err := sm.VerifyPIN(pin); err != nil {
	return err
}
```

Any failure ends the session, as does a SELECT, which the channel refuses to send. Command chaining is not supported under secure messaging; a long command goes as one extended APDU. The implementation follows OpenSC's `card-piv.c`. Its tests replay a recorded session with goodpiv, a card that implements secure messaging and is itself tested against OpenSC.

## Passive slot inspection

Use `adapters/slots.DescribeSlot` when an application needs both public-key
provenance and private-key state. `SlotDescription.PublicKeySource` distinguishes
`metadata`, `stored_template`, and `certificate`; it is empty when no public key
was read. The CLI exposes the same value as `public_key_source` in JSON and shows
the public algorithm and source alongside the private-key state in text output.

A saved public template or certificate cannot prove that the corresponding
private key is still on the card. Without authoritative vendor metadata,
`KeyState` stays `unknown` with reason `unobservable`, even when a public key and
its algorithm are available. Read failures remain errors. `ReadPublicKey` keeps
its existing return type; callers requiring this distinction should inspect the
slot description instead.

Managed `piv key delete` prefers native deletion or vendor slot reset. On
YubiKey, `piv key delete <slot> --allow-replacement` permits replacement if the
card reports `MOVE KEY` as unsupported. It generates a new P-256 key before
clearing the old certificate and managed public data. A private key remains.
On cards with key metadata, it records the replacement fingerprint in the
standalone slot object before public cleanup.

Managed key replacement invalidates old public copies and certificates.
Certificate installation and removal preserve the public component through the
selected adapter. The CLI requires an adapter that implements the requested
managed key operation. Standard mode and unmatched readers retain standard PIV
inspection and certificate commands.

SafeNet Fusion supports [managed import into empty primary and retired PIV
key slots](docs/safenet-fusion.md#managed-key-import), inspection,
[certificate installation, renewal and removal](docs/safenet-fusion.md#retired-slot-certificates)
and single-slot deletion. All 24 slots have simulator coverage. Key generation
remains limited to primary Fusion slots. One Fusion with admin applet
`v4.00` passed 92 managed imports across 23 slots and six EC generations,
each followed by managed deletion. An RSA-3072 certificate lifecycle also
passed in slot `83`. [Physical qualification matrix](docs/safenet-fusion.md#hardware-qualification-matrix)

`ManagedKeyState` distinguishes saved logical
records from physical key state; `PublicKeyError` exposes contradictory or
unreadable evidence even when metadata provides the key. See
[public-key lifecycle and compatibility](docs/public-key-lifecycle.md) for storage
formats, legacy limitations, partial-failure handling and hardware qualification.
On YubiKey NEO, unsupported `GET METADATA` permits public-object and PIN status
fallbacks. PUK retries can remain unknown, while management-key retries are
unlimited. Real metadata read or parse failures are returned as errors.

## Security and operational caveats

- Real hardware operations can be destructive. Review `setup`, `mgm`, `key delete`, `key generate`, and `cert delete` commands before using them on a live token.
- SafeNet and YubiKey support includes vendor-specific handling for factory-default credentials and reset flows. Treat those defaults as onboarding aids for uninitialized devices, not as acceptable production settings.
- APDU tracing can capture credential material and token metadata. If you use `--trace` or store debug output, keep it out of shell history, issue trackers, and public archives.
- The emulator is useful for tests and smoke validation, but it is not a full replacement for vendor firmware behavior.

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
