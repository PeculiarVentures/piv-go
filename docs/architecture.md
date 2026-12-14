# Architecture Overview

`piv-go` is organized as a layered Go module so that transport, protocol, vendor behavior, and user-facing tooling stay separated.

```text
Application Layer -> PIV Client API -> PIV Core -> ISO 7816 -> PC/SC Transport -> Smart Card
```

## Packages

- `pcsc/` wraps `github.com/ebfe/scard` and contains the only direct PC/SC calls.
- `iso7816/` handles command encoding, response parsing, status words, and BER-TLV structures.
- `piv/` exposes the public PIV client and command helpers built on top of a card transport.
- `adapters/` adds vendor-aware behavior and higher-level token workflows.
- `emulator/` provides emulator-backed helpers used by tests and some diagnostics.
- `cmd/piv/` exposes the public CLI surface.
- `internal/cli/app/` contains CLI-only orchestration such as output formatting, target resolution, and mutation planning.
- `internal/rsascheme/` contains reviewed host-side RSA scheme encoding and exact verification helpers, separated from card transport.
- `integration/` contains opt-in hardware qualification tests; its `hardware` build tag excludes device operations from normal tests.

## Design constraints

- Upper layers should not import `scard` directly; all transport-specific behavior belongs in `pcsc/`.
- Vendor-specific flows belong in adapter packages, not in the core `piv/` client.
- The CLI stays thin. Business logic should be reusable from library packages or CLI app services.
- Emulator behavior is kept distinct from production adapter code when practical.

## Runtime model

For a real token workflow, the typical sequence is:

1. Establish a PC/SC context.
2. Discover and connect to a reader.
3. Select the PIV application.
4. Run standard or vendor-specific operations through the `piv` client and adapters.

The repository also contains emulator-backed tests so that core flows can be validated without physical hardware, but the emulator does not promise exact parity with every token family or firmware revision.

Managed public-key persistence belongs to the vendor adapters. Slot inspection
shares one parser/merge contract for physical key state, logical managed records,
public material and consistency errors. Adapters read related objects in one
transaction and inspect the current card state before each mutation. The CLI
keeps confirmation and credential input outside that scope. See
[public-key lifecycle](public-key-lifecycle.md) for storage formats, mutation
and transaction contracts, and the qualification matrix.

## YubiKey applet selection

| Operation | Connection effect |
| --- | --- |
| `PIVVersion`, `PINStatus`, `ManagementKeyStatus` | Read the current PIV applet without selecting another applet or presenting a credential. Legacy PIN status fallback uses empty VERIFY. |
| `DescribeSlot` and other managed operations | An outer session transaction normally reselects PIV, which can clear authentication. Nested transactions and active Secure Messaging retain the selection. |
| `ReadDeviceInfo` | Starts with PIV selected. An unqualified response or active Secure Messaging leaves the selection intact. The qualified path switches to Management and restores PIV before ending the transaction. Treat authentication as cleared after a switch attempt. Discard the connection on `ErrPIVRestore` or `piv.TransactionEndError`. |
| `OTPStatusVersion`, `SupportsDeleteKey`, `SupportsP384` | Select OTP and attempt to return to PIV even on failure. A switch can clear PIN and management-key authentication. |
| `SerialNumber`, `Identity`, `Label` | Select PIV for GET SERIAL and can fall back to OTP on specific statuses or invalid serial data. A switch can clear both PIV authentications. |
| `GenerateKey`, `ImportKey`, `AttestKey` | A firmware check can switch to OTP and return to PIV. Key generation and import can also read Management for existing FIPS policy and return to PIV before authenticating for the write. |

### Device information qualification

`ReadDeviceInfo` is qualified for USB CCID through PC/SC on basic logical
channel 0 with PIV selected and no Secure Messaging. The gate requires an
attested single-frame PIV GET VERSION response before attempting any SELECT.
The active connection and caller supply the transport conditions.

| Identified physical device and firmware | Direct PIV version | Device information from PIV |
| --- | --- | --- |
| Ordinary YubiKey 4, 4.2.8 | `04 02 08` with `9000` and exactly three data bytes | Qualified. On 11 December 2026, Management SELECT, one READ CONFIG page and PIV restoration all succeeded. PIN-once signing and protected management operations returned `6982` after restoration and succeeded again after fresh authentication. |
| YubiKey NEO, 3.4.9 | `01 00 04` | Unavailable before SELECT. The next GET VERSION succeeded on the same PIV connection. |
| YubiKey 5C NFC Enhanced PIN preview, 6.0.0.alpha.8 | `00 00 01` | Unavailable before SELECT. The next GET VERSION succeeded. The preview applet version supplies no physical identity. |
| Ordinary YubiKey 5C NFC, 5.4.3 | `05 04 03` | The physical sample completed the round trip. The same version is documented for [YubiKey 5 FIPS](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-overview.html), so this response leaves the transition unqualified. |
| Other responses and device variants | Any remaining version or continuation | Unavailable before SELECT. |

The 4.2.8 exchange uses Management SELECT with short Le `00` and READ
CONFIG without Le. The observed page contained one-byte USB supported and
enabled masks and a four-byte serial. The version tag, form factor, and
FIPS masks were absent. The physical Management SELECT returned 30 printable
ASCII bytes and ended with the firmware version `4.2.8`. The parser uses a
single trailing version token as fallback when the configuration version
tags are absent. The model stays unknown when Management provides
insufficient facts. PIV GET VERSION is recorded separately from physical
firmware. [Yubico Management smart card backend](https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/management.html#ManagementSession)

`ParseDeviceInfo` accepts complete pages after a caller removes transport
framing. The PIV path and the existing FIPS preflight require exact page
length, one optional boolean continuation per page, and at most 256 pages.
FIPS preflight also rejects ambiguous identity fields and keeps its existing
5.7+ applicability and separate YubiKey 4 FIPS version rule. Standalone
Management, OTP, and HID callers own their transport framing and selection.
