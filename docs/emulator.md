# Offline PIV emulator

Virtual cards work with the same `piv.Client` and vendor adapters as physical
cards. The `emulator/sim`, `emulator/simtest`, and `emulator/store` packages
work without PC/SC or cgo. [Virtual CLI mode](CLI.md#work-with-a-virtual-card)

## Create a test card

`simtest.New` creates a card with factory test credentials. `simtest.Connect`
opens a connection and selects PIV. At cleanup the test closes the connection
and reports simulator problems, including unmodeled commands and unused faults.

```go
card := simtest.New(t, sim.Spec{
    Model:  "yubikey-5c-nfc-5.7.4",
    Serial: 12345678,
    Slots: map[piv.Slot]sim.Slot{
        piv.SlotAuthentication: {Key: piv.AlgECCP256},
        piv.SlotSignature:      {Key: piv.AlgECCP256, SyntheticCertificate: true},
        piv.SlotKeyManagement:  {Certificate: der},
    },
    Objects: map[uint][]byte{piv.ObjectCHUID: chuid},
    Retries: sim.Retries{PIN: &sim.Retry{Left: 1}},
})
_, client := simtest.Connect(t, card)
```

Pass `card.Info().ReaderName` to `adapters.WithReaderName` to resolve its
vendor adapter. Use `sim.Create` directly to supply a repository or credentials.
Pass nil credentials to use the factory test values, use `sim.FactoryCredentials`
to access those values, or use `sim.NewTestCredentials` for a random test kit.
Both helpers take the model ID.

A minimal specification sets `Model`. User slots and CHUID then start empty,
the simulator chooses a nonzero serial, and retry counters start at their model
limits. Fusion starts with a synthetic label. To seed a slot, select a key
algorithm, supply certificate DER, or set both a key algorithm and
`SyntheticCertificate` to generate a matching pair. Omit empty slots. For
CLI signing with a seeded key on Fusion, YubiKey NEO, or YubiKey 4, set
`SyntheticCertificate` so `piv key sign` can read the public key from the slot
certificate. Object values contain the complete response payload, including
the outer `53` TLV for PIV data objects.
An empty value seeds an absent object and can suppress Fusion's built-in label.
On Fusion, a mirror and its standard object ID can address the same storage.

A JSON specification uses the same fields.

```json
{
  "model": "yubikey-5c-nfc-5.7.4",
  "serial": 12345678,
  "slots": {"9c": {"key": "p256", "syntheticCertificate": true}},
  "objects": {"5fc102": "5300"},
  "retries": {"pin": {"left": 1}}
}
```

Use `piv sim create --from card.json` with the store and card ID. Slot references,
object IDs, object responses, and supplied certificate DER use hexadecimal.
The key names are `p256`, `p384`, `rsa1024`, `rsa2048`, `rsa3072`, `rsa4096`,
`ed25519`, and `x25519`. The model determines which algorithms and slots are
supported. Fusion rejects `rsa1024` key seeds. Seed X25519 as a key-only
slot. Matching synthetic certificates use RSA, ECDSA, or Ed25519 keys.
A JSON retry entry requires `left`. An omitted or zero `max` uses the
model default. Setting `left` to zero starts with that credential blocked.
Omit the whole entry to use the model's initial counter. Supply custom
synthetic credentials through `sim.NewCredentials` in Go or `--prompt` in
the CLI.

## Save or restore a card

On macOS and Linux, `store.OpenDir` opens a private filesystem repository.
`sim.Open` reopens a previously created card ID with the model compiled into
the current build. A version 3 snapshot stores the model ID, card identity,
initial state and current state. A model fix applies on the next open when
the saved state remains compatible. A legacy YubiKey snapshot saved with
per-slot standalone public-key cells requires a build newer than v0.11.0.
Snapshots containing data in the additional PIV objects require a build
that supports those selectors.

Opening a card requires a known snapshot version and model, valid state for
that model, and an exact match with the bytes the simulator would write.
The file store's checksum also detects accidental changes to the saved
contents. Versions 1 and 2 require recreating the card. Use `piv sim create`
with a new ID or `sim.Create` in Go tests.

Close devices when finished so other processes can open their IDs. Each
device allows one active connection. Closing a connection preserves the
device session. `Reinsert` clears the session. With all connections closed,
`RestoreInitial` restores the saved initial state and clears the session.

The file store publishes complete revisions atomically and supports recovery
after process termination. A directory sync failure after publication reports
degraded durability. An unknown publication result requires reopening and
checking the state before retrying an operation. The private file store keeps
synthetic credentials and PKCS#8 private keys in plaintext.

## Migrate from v0.10.0

- Replace `piv sim profiles` with `piv sim models`. Choose a model ID from
  that list. For example, use `piv sim create --model safenet-fusion-4.00`
  in place of `piv sim create --image fusion-public@1 --factory`. Factory
  test credentials are now the default. Use `--from` for custom initial
  contents and `--prompt` for custom synthetic credentials.
- Replace `emulator/catalog` lookups with `sim.Models` or `sim.LookupModel`.
  Express the image's initial contents as a `sim.Spec` and pass it to
  `sim.Create` or `simtest.New`.
- For tests using `emulator/replay`, use `simtest` for modeled card behavior.
  For exact scripted exchanges, keep the script in a test double that
  implements `piv.Card`.
- Recreate saved v1 and v2 cards with the chosen model or JSON specification
  and a new card ID. New cards use snapshot format v3.

## Models and evidence

| Model | Modeled coverage |
| --- | --- |
| `safenet-fusion-4.00` | Admin applet v4.00, shared certificate and mirror views, AES-128 management authentication, primary slot generation, primary and retired slot import and signing, and Fusion reset |
| `yubikey-neo-3.4.9` | PIV applet 1.0.4, OTP status 3.4.1 and serial fallback, Management selection and recovery, four primary slots, RSA and P-256 signing and import, P-256 agreement, and 3DES management-key rotation |
| `yubikey-4-4.2.8` | PIV, OTP and Management, primary and retired slots, RSA and ECDSA signing and import, P-256 and P-384 agreement, and 3DES management-key rotation |
| `yubikey-5c-nfc-5.4.3` | Native metadata and serial, RSA and ECDSA signing and import, P-256 and P-384 agreement, synthetic attestation, and public object and credential workflows |
| `yubikey-5c-nfc-5.7.3` | Native deletion, RSA through 4096 bits, ECDSA and Ed25519 signing, full modeled key import, P-256/P-384/X25519 agreement, and synthetic attestation |
| `yubikey-5c-nfc-5.7.4` | Paged Management configuration, extended generation and native deletion, full modeled key import, P-256/P-384/X25519 agreement, and synthetic attestation |

`piv sim models --json`, `sim.Models`, and `sim.LookupModel` list the
behavior sources and their scope. `hardware` marks direct measurements.
`derived` marks documented behavior and extrapolations from measurements.
`synthetic` marks behavior supplied by the simulator, such as a successful
RSA-2048 generation on Fusion by default. Three physical attempts lost
their replies and produced no confirmed working key.
[SafeNet hardware qualification matrix](safenet-fusion.md#hardware-qualification-matrix)

### SafeNet eToken Fusion

The [Fusion PIV APDU reference](safenet-fusion-apdu.md) describes the
physical exchanges and the SDK rules behind this model.

Initial retry limits are five for PIN and PUK and sixteen for the
management key. Supply certificates with `Spec.Slots`, provision CHUID
with `Spec.Objects`, and configure initial retry counters with `Spec.Retries`.

The Fusion model reports the `v4.00` admin version, a representative
four-byte DF39 status, the 70 mirror identifiers in DF34 and the 27 admin
object identifiers in DF35. It also exposes PIV Discovery (`7E`) and the
admin object descriptors used by `InitializeToken`. New Fusion sessions
return `6881` for those admin reads until channel 1 selects the admin applet.
Mirror `FFF355` reads the label and `FFF356` reads the synthetic serial.
A PIV SELECT returns the observed 19-byte FCI. An empty SELECT on vendor
channel 2 returns the observed 105-byte FCI shape with synthetic values.
The expanded credential metadata reads the current counters from the card
state and uses synthetic bytes in opaque fields. Empty PIN VERIFY with short
`Le=00` reports the remaining PIN attempts,
including `63C0` when blocked. Empty PUK VERIFY reports `6A88`. Empty
`FFF323` reports `6A82`. These reads leave the saved counters intact.

Through the SafeNet SDK, Fusion supports `InitializeToken` with CHUID
provisioning and container cleanup, `ResetSlot` for all four primary and
20 retired slots, and [full token reset](#fusion-token-reset).
After management authentication, clearing an observed generation container's
`7F48` or `7F49` object and clearing a PIV certificate or mirror update
separate parts of the virtual state. Seed an occupied container with a key in
`Spec.Slots`. Each successful
write persists independently. Reopen the card to inspect the effects of
an interrupted operation. Use the SDK for initialization and reset in
virtual mode.

Fusion generates and signs with RSA-2048, P-256, and P-384 in all four
primary slots. The SafeNet adapter authenticates the
management key and loads six domain parameters before EC generation. The
hardware run verified P-256 and P-384 generation in `9A`, `9D`, and `9E`.
A generated key survives certificate replacement or removal and reopens
with the card snapshot. Signing requires PIN verification.

A P-384 GENERATE without all six parameters returns `6A80`. On an empty
`9A` with both public views absent, the simulator persists the measured
metadata `8A=04`, `80=14`, and `9D=00` at `FF900A`. Both public views
remain empty after reopening, and the container has no signing key. An
explicit primary-slot reset clears the incomplete container. The test
reopens the reset card, generates P-384 with the six parameters, and
verifies signatures from the recovered and neighboring slots.

An authenticated RSA-1024 GENERATE on an empty `9A` returned `6A80` and left
the slot empty in the hardware run. The simulator assumes the same refusal
in `9C`, `9D`, and `9E` and preservation of existing keys and public objects
when refusing the command in an occupied slot.

RSA-2048 generation is a synthetic success by default.
The regression test uses `FaultDropAfterCommit` on `CommandGenerateKey` to
reproduce a lost response in `9A`. The reopened `9A` container reports
`8A=05`, `80=07`, and `9D=55` with both public views absent, as observed on
one card and reader setup. [Hardware qualification matrix](safenet-fusion.md#hardware-qualification-matrix)

Authenticated component-wise `PUT DATA` imports P-256, P-384, RSA-2048,
and RSA-3072 into an empty Fusion key object. New cards model all four
primary slots and all twenty retired slots (`82`–`95`). The December 2026
hardware run covered the 23 writable slots reserved for testing. The
separate algorithm comparison used `9D`. The compiled Fusion model supplies
the mirror mappings when a card is created or opened.

For an imported RSA-3072 key, a valid extended GENERAL AUTHENTICATE with
`Lc=394` leaves the simulated connection unusable and returns a transport
error without a status word. The SafeNet runtime sends this request as two
short frames with `Lc=216` and `Lc=178`. The first returns `9000`, and the
second returns `6188` with 256 response bytes. GET RESPONSE returns the final 136 bytes and `9000`. The SDK
reassembles the response into a verifiable signature.

In the Fusion model, a retired slot's standard certificate object and
mirror share storage. Installing or renewing a certificate changes both
views. Certificate-only removal replaces the shared certificate with a
recovered public-key template. The key remains usable after reopening.
The hardware run verified the certificate lifecycle in slot `83`. See
[retired-slot certificate checks](safenet-fusion.md#retired-slot-certificates)
for coverage of independent objects.

Each upload targets one slot. The simulator discards staged components on
rejection, interruption, transaction boundaries, or disconnect. Once the
last valid component arrives, the snapshot holds the key and its imported
origin. Metadata reports `9D=AA` while the imported public component is
present. Generated keys report `9D=55`. PIN verification
authorizes the simulator's ECDSA signing and RSA private operations with the
reconstructed key.

The public mirror is a separate write and accepts the captured vendor RSA
template bytes as well as canonical templates. A mirror write or clear
updates the associated standard public alias. `7F48`, `7F49` and the
mirror `53` clear act independently. Intermediate chained `PUT DATA`
frames accept both the SDK form and the vendor's short `Le=00`. The
simulator rejects the observed vendor RSA-4096 component with `6A80` after
its final fragment. [SafeNet import observations](safenet-fusion.md#vendor-key-import-and-deletion)

### Fusion token reset

To exercise the card protocol, select PIV on a disposable `safenet-fusion-4.00`
device and call `safenet.Adapter.ResetToken` with the current AES-128
management key in the session and the current PUK in `ResetTokenParams`.
The SDK clears all 24 key containers and public objects, restores the
adapter's default PIN, PUK and management key, and authenticates with the
restored management key. Reopen the card to check the saved result.
Use `Device.Events()` to inspect selectors and status words. Leave raw
APDU logging disabled during reset because the SDK sends credentials
in command payloads.
The CLI's `piv sim restore` restores the saved initial credentials and seeded
objects through the repository.

During discovery the adapter selects the admin applet on channel 1 and
reselects PIV on channel 0. The simulator retains an existing management
authorization across that PIV reselection only when both authentication
and admin selection occurred in the same active transaction. Reselection
still clears PIN authorization and any pending challenge. Protected
writes still require management authentication.

An incorrect management key stops reset before any container clear.
The SDK presents the PUK **after** clearing objects, so a wrong PUK can
leave the keys erased and the original credentials in place. An interrupted
reset can also leave a partially cleared slot. Check the saved state and
retry counters before deciding how to proceed.
See the [reset evidence and simulator assumptions](safenet-fusion.md#simulator-reset-behavior).

### YubiKey 5C NFC models

Passive USB CCID readings of the 5.4.3 sample qualified SELECT PIV,
GET VERSION (`FD`), direct GET SERIAL (`F8`), and GET METADATA (`F7`).
The PIN and PUK records report their own limit and remaining attempts.
The management record reports 3DES by default. Empty slot metadata and
OCC metadata return `6A88`. OTP SELECT and STATUS return six-byte
responses with the firmware prefix. Synthetic serials and object contents provide test fixtures.

The models fill the trailing OTP status bytes and the Management SELECT
text with synthetic values. On 5.4.3 and 5.7.3 the single READ CONFIG page
contains the firmware version, form factor, synthetic serial, and PIV-only
capability masks. The 5.4.3 sample reported additional fields and USB masks
of `033F`. The adapter uses READ CONFIG for the FIPS identity preflight on
relevant 5.7.3 and 5.7.4 operations.

Management READ CONFIG accepts both `00 1D <page> 00` and
`00 1D <page> 00 00`. On the measured 4.2.8 and 5.4.3 cards, both forms
return identical data and requesting page 1 repeats page 0. The models
preserve that behavior with their existing payloads. The 5.7.4 model
retains its two distinct pages with both forms. The 5.7.3 model supports
page 0 with both forms. Its page-selection behavior awaits physical
qualification.

The YubiKey 5 models require 6–8 bytes for stored PINs
and PUKs. PINs on all three versions and PUKs on 5.7.3 and 5.7.4 use ASCII
bytes. The 5.4.3 PUK can also use bytes `80`–`FE`, with `FF` reserved for
APDU padding in the emulator. Invalid replacements return `6985` on CHANGE REFERENCE
DATA. The model applies the same status when RESET RETRY COUNTER rejects
the proposed PIN. [Yubico PIN and PUK rules](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html) · [CHANGE REFERENCE DATA](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/change-ref.html)

Use `Spec.Retries` to configure 1–255 attempts per credential. GET
METADATA returns the full limit and remaining count. The `63Cx` status
saturates at `63CF` for 15 or more attempts remaining. The snapshot preserves
the card's configured retry limits and applies the model's credential rules
on reopen. [Yubico PIV command behavior](https://docs.yubico.com/yesdk/users-manual/application-piv/commands.html)

The YubiKey 5 models support 3DES, AES-128, AES-192, and AES-256 management
authentication and rotation. The 5.4.3 model defaults to 3DES and the
5.7.3 and 5.7.4 models default to AES-192. Use the management key from
the instance's synthetic credential kit. Management rotation models the
no-touch form (`P2=FF`). Slot policy values are stored as metadata.
[Yubico firmware guide](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html#piv-enhancements) · [SET MANAGEMENT KEY](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/set-mgmt-key.html)

| Firmware | Generation algorithms | Native deletion |
| --- | --- | --- |
| 5.4.3 | RSA-1024, RSA-2048, P-256, P-384 | `F6` with P1 `FF` returns `6D00` |
| 5.7.3 | RSA-1024, RSA-2048, RSA-3072, RSA-4096, P-256, P-384, Ed25519, X25519 | `F6` with P1 `FF` clears the modeled key in a user slot |
| 5.7.4 | RSA-1024, RSA-2048, RSA-3072, RSA-4096, P-256, P-384, Ed25519, X25519 | `F6` with P1 `FF` clears the modeled key in a user slot |

The 5.7.3 model follows YubiKey Manager's 5.7.0 version check for these
algorithms and native deletion. The Technical Manual's command sections list
5.7.4. Exact 5.7.3 behavior awaits physical qualification. [YubiKey Manager 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py) · [Yubico PIV manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html#advanced-key-management-functions)

The models store generated public metadata and slot state for the four
primary and twenty retired user slots. The native delete command clears the
key metadata and preserves the certificate and any separate public object
for the SDK to clean up. The simulator uses its own object and transport
limits. [Yubico GET METADATA format](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html)

### YubiKey 5.7.x import and agreement

Both 5.7.x profiles accept imports of RSA-1024, RSA-2048, RSA-3072,
RSA-4096, P-256, P-384, Ed25519, and X25519 into the four primary and
twenty retired user slots. They use the SDK's existing short command chains
for larger RSA imports. Native metadata reports the imported public key,
origin, and slot policies after reconnecting and reopening the card.

Generated and imported P-256, P-384, and X25519 keys support key agreement
through GENERAL AUTHENTICATE. P-256 and P-384 use the peer point in tag
`85`, and the shared secret comes from the existing curve implementation.
The private operation enforces the slot's PIN policy and touch requirement.
Invalid peer encodings return `6A80` and preserve the key. The modeled
`Never`, `Once`, and `Always` PIN policies apply to agreement as they do
to signing.
[Yubico key-agreement APDU](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-key-agree.html)

The newly enabled imports, P-256/P-384 agreement on both profiles, and
X25519 agreement on 5.7.3 are derived from Yubico's command formats and
the existing 5.4.3 and 5.7.4 implementations. They await physical-card
qualification on each exact firmware. The existing 5.7.4 captures below
cover a subset of these operations. Additional 5.7.4 captures are tracked
in the shared hardware checklist.
[Import and agreement qualification](https://github.com/PeculiarVentures/piv-go/issues/98) · [5.7.4 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117)

The 5.7.3 modern algorithm matrix follows YubiKey Manager's 5.7 minimum
version check. The technical manual lists the added import algorithms under
5.7.4, so exact 5.7.3 support still needs to be measured.
[YubiKey Manager version check](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py#L589-L596) · [Yubico import algorithm matrix](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html#import-a-key)

On the Enhanced PIN preview (`6.0.0.alpha.8`, PIV `0.0.1`), all eight
imports succeeded in slots `9A` and `95`, with matching public keys after
reconnecting. Generated and imported P-256, P-384, and X25519 keys agreed
with the host peer in both slots. The agreement requests returned `6982`
before PIN verification after a PC/SC session reset, then succeeded under
PIN Once. RSA and Ed25519 signatures from the imported keys also verified.
Both test slots were empty after cleanup.

Earlier 5.7.3 snapshots can contain generated X25519 slots with public
metadata and no saved private key. Those snapshots still open and expose
the original metadata. Agreement on such a slot retains its previous
`6A86` response. Generate or import a replacement X25519 key to use agreement.

### Hardware-qualified YubiKey 5.7.4

The 5.7.4 model represents an ordinary non-FIPS YubiKey 5C NFC that
reported 5.7.4 from PIV, OTP, and Management over USB.
The read trace covered native PIN and PUK counters, AES-192 management
metadata, the direct PIV serial, and `6A88` for OCC and the empty slot `95`.
The Management applet returns two READ CONFIG pages. Page 0 advertises
another page and reports USB and NFC capability masks `033F`. Page 1
reports clear FIPS capability and approval masks. The emulator uses a
synthetic serial and includes the fields used by the SDK for non-FIPS
preflight. The modeled pages are 36 and 11 bytes including the status word.
The captured 62- and 44-byte pages include additional fields whose values
were omitted from the sanitized trace.

The hardware run verified RSA-3072 and RSA-4096 signatures with SHA-256
using PKCS#1 v1.5 and PSS with a 32-byte salt, Ed25519 signatures on empty
and 36-byte messages, and X25519 agreement. The same operations succeeded
after importing those algorithms, and an imported P-256 key signed a
SHA-256 digest. GET METADATA matched the public key and reported the key
origin, PIN Once, and touch Never for all nine keys. One PIN verification
and one AES-192 management authentication covered the run.

The regression compares command and response shapes, including the chained
RSA imports and GET RESPONSE sequences, and verifies signatures and shared
secrets with synthetic keys. Native deletion (`F6 FF 95`) restored `6A88`
for slot metadata. The certificate and standalone public-key objects returned
`6A82` before and after each key. The capture covers the observed slot,
inputs, and successful operations with PIN Once and touch Never.

A read-only comparison with the Enhanced PIN YubiKey 6 preview
(`6.0.0.alpha.8`) matched the response lengths and statuses for the common
PIV, OTP, and Management SELECT requests, direct serial read, and native
credential and management metadata. The preview reported `0.0.1` from PIV
and OTP and returned different Management pages. Use that preview for
common APDU framing checks and keep 5.7.4 configuration expectations tied
to the 5.7.4 capture. [Preview signing qualification](signing-qualification.md#preview-test-environment)

### Shared cryptography and PIV signing

| Model | RSA key sizes | ECDSA curves | Ed25519 |
| --- | --- | --- | --- |
| `yubikey-neo-3.4.9` | 1024, 2048 | P-256 | — |
| `yubikey-4-4.2.8` | 1024, 2048 | P-256, P-384 | — |
| `yubikey-5c-nfc-5.4.3` | 1024, 2048 | P-256, P-384 | — |
| `yubikey-5c-nfc-5.7.3` | 1024, 2048, 3072, 4096 | P-256, P-384 | Yes |
| `yubikey-5c-nfc-5.7.4` | 1024, 2048, 3072, 4096 | P-256, P-384 | Yes |

Use `Spec.Slots` to supply synthetic key and certificate pairs for signing
tests. Reopening and restoring the card preserve the initial pairs. YubiKey
4.2.8 also exercises the SDK's RSA-generation guard.

The SDK sends the complete host-encoded RSA representative for PKCS#1 v1.5
and PSS. The emulator accepts short command chains and supported extended
APDUs. P-256 and P-384 accept digests of 1–32 and 1–48 bytes respectively
and return DER signatures. Ed25519 signs the supplied message, including an
empty message. The 5.7.3 algorithm matrix follows the YubiKey Manager
version check and awaits hardware qualification for that firmware.
[Yubico AUTHENTICATE signing](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-sign.html)

Signing supports `Never`, `Once`, and `Always` PIN policies. `Once`
requires a successful VERIFY with a PIN in the current session. With
`Always`, verification normally applies to the next operation, starting at
the first APDU of a chain. On 4.2.8 and 5.4.3, a missing-touch timeout leaves
that verification available for retry. A successful operation or an abandoned
command chain consumes it.
[Yubico PIN and touch policies](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html)

### Virtual touches

`Device.Touch()` queues one user-presence event for a subsequent signing,
key-agreement or management-authentication request. `sim.WithTouchHandler` can
acknowledge each requested touch during `sim.Create` or `sim.Open`. Its
`TouchRequest` identifies the slot or management reference and policy. The
handler runs while the device is locked and must not call device methods. A
declined or missing touch returns the modeled timeout status immediately.

Touch `Always` consumes a presence event for each signature. Touch `Cached`
uses a device-wide 15-second cache. `sim.WithClock` supplies
a clock for tests that need to advance the cache lifetime without waiting.
Queued touches and cached presence are volatile. Reinsertion, PIV factory
reset, restore and closing the device clear them. The `Never` policy requests
no touch and leaves a queued event available for a protected operation.
The lifetime follows Yubico's definition of cached presence since the last
device touch. A touch acknowledged for another protected operation can
therefore refresh this timestamp.
[Yubico touch policy definition](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html)

The physical YubiKey 4.2.8 accepted `Always` signing with a separate touch
for each operation and after reconnecting without a card reset. On 5.4.3,
one `Cached` touch allowed signatures by the same and a different cached
slot. Repeated PIV selection and reconnecting without a card reset preserved
the cached presence. Waiting 16 seconds expired it. The simulator clears
cached presence on reset; the reset boundary within a live hardware cache
window still requires qualification. Both cards waited for a touch before
a missing PIN was rejected with
`6982`. Without a touch, a request returned `6982` after roughly 12–15 seconds.
A touch alone does not authorize a signature that requires PIN verification.
`Cached` generation and import returned `6A80` on 4.2.8. P-256 key agreement
requested touch on both physical cards. The 5.7.4 simulator applies the same
touch gate to `CalculateSecret` with X25519 as derived behavior.
NEO 3.4.9 accepted and ignored the touch tag during direct SDK generation.
Its generated keys and earlier snapshots use the slot's PIN policy without
requiring a touch. The adapter's firmware check still applies when explicit
policies are requested through the managed key API.
The 5.7.x simulator signing behavior is derived from the measured
5.4.3 policy handling and awaits exact-firmware qualification.
[Signing touch qualification](https://github.com/PeculiarVentures/piv-go/issues/102)

On the 4.2.8 and 5.4.3 simulators, touch-aware management rotation accepts
`P2=FE` and persists the touch requirement with the new key. Earlier snapshots
omit this optional policy and reopen with the default no-touch requirement.
Snapshots containing the new management touch policy require a build that
supports that field.
No-touch rotation (`P2=FF`) restores that default requirement.
On the physical 4.2.8 card, SET MANAGEMENT KEY returned `9000` immediately,
as did the subsequent authentication challenge (`81`). The valid challenge
answer (`82`) required a touch. Without one it returned `6982` after about
14.4 seconds, and the managed SDK reported that the write had completed but
verification had failed. A separate touched rotation completed successfully.
The new key authenticated after reconnecting without a card reset. The old
key returned `6982`. Successful verification and later authentication each
used a physical touch in the comparison. Both cards wait for a touch before
rejecting an incorrect challenge answer. The simulator consumes a supplied
touch before checking the challenge answer.

Physical 5.4.3 accepted touch-required rotation with 3DES and AES-192. GET
METADATA reported touch policy `02` and factory flag `00` after rotation,
including when the key bytes stayed the same. With the factory bytes and
no-touch policy, the flag was `01` for 3DES and `00` for AES-192.
[Management touch qualification](https://github.com/PeculiarVentures/piv-go/issues/116)

Use `--sim-touch` with a virtual card to acknowledge touch requests for that
CLI execution. For example, a touch-required management rotation can run as
`piv --sim-store "$LAB" --sim-id "$ID" --sim-touch mgm rotate --touch --alg 3des --new-alg 3des`.
The flag requires both simulator selectors.

Both repositories persist synthetic private keys as PKCS#8. File snapshots
store these keys without encryption under the store's private directory
and file permissions.

### Synthetic YubiKey attestation

The three YubiKey 5 profiles serve an attestation certificate at `5FFF01`,
metadata for slot `F9`, and `ATTEST KEY` (`F9`) for generated keys in all
24 user slots. The default issuer is a published RSA-2048 test identity
shared by virtual cards. Its subject identifies the simulator. A returned
attestation certificate contains the slot's public key and can be verified against the
synthetic issuer. Its extensions report firmware, synthetic serial, PIN
policy, touch policy, and the USB-C keychain form factor.

The 5.4.3 hardware comparison verified a matching RSA-2048 certificate and
`F9` public-key metadata, PIN Once, touch Never, and imported origin. Empty,
imported, and reserved slots returned `6A80` for `ATTEST KEY`. Generated-key
attestation accepted omitted `Le`, short `Le=00` and `Le=01`, and `P2=01`.
A command with input data returned `6A80`. The simulator uses its regular
response continuation for the certificate and metadata.
Synthetic certificates have their own bytes and lengths. The 5.7.3 and
5.7.4 attestation behavior is derived from the qualified 5.4.3 behavior.
[Hardware checks](https://github.com/PeculiarVentures/piv-go/issues/93) ·
[Yubico attestation certificate format](https://docs.yubico.com/hardware/oid/oid-piv-arc.html)

In Go, set `Spec.AttestationAlgorithm` to a PIV algorithm identifier, for
example `sim.Spec{Model: "yubikey-5c-nfc-5.4.3", AttestationAlgorithm: piv.AlgECCP384}`.
The JSON `attestationAlgorithm` field accepts `rsa2048`, `p256`, `p384`, or
`mldsa87`. For example,
`{"model":"yubikey-5c-nfc-5.4.3","attestationAlgorithm":"p384"}` selects a
synthetic P-384 issuer. F9 metadata and the certificate signature use the
selected issuer. Both EC issuers use ECDSA with SHA-256. The ML-DSA-87 issuer
uses pure ML-DSA over the certificate's TBSCertificate bytes. A read-only
YubiKey 6 preview comparison observed ML-DSA-87 in F9. This configuration
option exercises that issuer algorithm on the existing simulator profiles.

The choice is stored in the card's immutable snapshot identity. Existing
v3 snapshots with no choice use RSA-2048. The compiled issuer and its choice
are preserved across reopening, reinsertion, `RestoreInitial`, and PIV
factory reset. After PIV reset, a newly generated key can be attested against
the original `5FFF01` certificate with the same F9 algorithm and signing key.
Hardware attestation trust remains outside the simulator's scope.

### YubiKey 5 object diagnostics

The 5.4.3 profile returns `6A82` for empty standard objects at `5FC107`,
`0101`, `0100`, `0102`, `0500`, `6010`, `6011`, `3001`, `6030`, `9000`,
`5FC104`, `5FC106`, `5FC10C`, `5FC122`, and `5FC123`. The existing CHUID
object at `5FC102` also returns `6A82` when empty. Reads of `5FC103`,
`5FC108`, `5FC109`, and `5FC121` return `6982` before PIN verification and
`6A82` afterward when empty. An empty vendor object at `5FFF02` returns
`6A82` before and after PIN verification. These responses preserve the connection
for subsequent reads.

The physical YubiKey 5C NFC 5.4.3 comparison covered all 21 selectors before
and after PIN verification. PIV GET VERSION succeeded after every probe,
and the PIN retry count was preserved. The 5.7.3 and 5.7.4 profiles use
the same behavior as derived coverage until the corresponding firmware
is measured. The CLI's `diag object list --json` completes on all three
profiles without PIN verification and reports populated certificates.
[Object diagnostics qualification](https://github.com/PeculiarVentures/piv-go/issues/107) ·
[5.7.4 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117)

#### Public reads on YubiKey 5.4.3

On a physical YubiKey 5C NFC 5.4.3 over USB, the following GET DATA
commands ran after selecting PIV without PIN or management-key
authentication.

| Selector | Command without `Le` | Response |
| --- | --- | --- |
| Discovery Object | `00 CB 3F FF 03 5C 01 7E` | `7E 12 4F 0B A0 00 00 03 08 00 00 10 00 01 00 5F 2F 02 40 00 90 00` |
| Empty `7F61` | `00 CB 3F FF 04 5C 02 7F 61` | `6A 82` |

Short `Le=00` returned the same responses. Short or extended `Le=1` returned
`7E 61 13` for the Discovery Object, and GET RESPONSE (`00 C0 00 00 13`)
returned the remaining 19 bytes and `9000`. The empty `7F61` response stayed `6A82`
with short `Le=1`. PIV GET VERSION returned `05 04 03 90 00` on the same
connection after the probes.
[5.4.3 public object read qualification](https://github.com/PeculiarVentures/piv-go/issues/144)

GET METADATA (`00 F7 P1 P2`) also worked without authentication. A sweep of
all 256 references on the card with empty user slots returned `6A88` for
every reference without metadata. PIN (`80`) and PUK (`81`) returned
algorithm `FF`, factory flag `01` and retry counts `03 03` at their factory
settings. Management key (`9B`) returned algorithm `03` (3DES), policy bytes
`00 01` and factory flag `01`. No-data requests produced identical responses
for `P1=00`, `01`, `02` and `FF` on references `00`, `80`, `81`, `82`, `96`,
`9A`, `9B` and `F9`. A sweep of all 256 P1 values at extended maximum `Le`
confirmed identical responses for `80` and `F9`. Short and extended requests
with one command data byte returned `6A80`. The card ignored longer command
data and returned the usual metadata or absence status for the reference.

The sample honored short and extended `Le`. For the ten-byte PIN, PUK and
management responses, `Le=1` returned the first byte and `6109`, and GET
RESPONSE returned the remaining nine bytes and `9000`. The 279-byte
attestation metadata at `F9` reported RSA-2048 (`07`), PIN Once and Touch Never
(`02 01`), imported origin (`02`), and an RSA public key.

| `Le` | First frame payload and status | GET RESPONSE payloads and statuses |
| --- | --- | --- |
| Omitted, short `00` or extended `00 01 00` | 256 bytes, `6117` | 23 bytes, `9000` |
| Short `01` or extended `00 00 01` | 1 byte, `6100` | 256 bytes, `6116` then 22 bytes, `9000` |
| Short `FF` | 255 bytes, `6118` | 24 bytes, `9000` |
| Extended `00 01 01` | 257 bytes, `6116` | 22 bytes, `9000` |
| Extended `00 01 16` | 278 bytes, `6101` | 1 byte, `9000` |
| Extended `00 01 17` or `00 00 00` | 279 bytes, `9000` | — |

An extended request containing two or more data bytes and no `Le` also
returned all 279 bytes with `9000`. A short request with the same data and
no `Le` began with a 256-byte response and `6117`.

The simulator uses its configured synthetic attestation issuer for the
public key in F9. It applies the measured response framing to that
metadata, with the payload length determined by the issuer algorithm.
PIV GET VERSION succeeded after the hardware metadata probes.
[5.4.3 metadata read qualification](https://github.com/PeculiarVentures/piv-go/issues/148)

#### Writable objects on YubiKey 5.4.3

The 5.4.3 profile supports `PUT DATA` at `5FC103`, `5FC104`, `5FC106`,
`5FC107`, `5FC108`, `5FC109`, `5FC121`, `5FC122`, and `5FFF02`. On a physical
YubiKey 5C NFC with this firmware, writes of `53 03 01 02 03` returned `9000`
after management-key authentication and `6982` without it, including with
only PIN verification. The bytes read back unchanged after reconnecting.
Reads of populated `5FC103`, `5FC108`, `5FC109`, and `5FC121` return `6982`
before PIN verification and `9000` afterward. With management-key authentication
alone, `53 00` returned `9000` and cleared each object. A subsequent read
returns `6A82` once any required PIN verification is done.

Writes to `0101` and `3001` return `6982` before management-key authentication
and `6A80` afterward. Both selectors return `6A82` on reads. PIV GET VERSION
succeeds after the refused writes.
[5.4.3 object write qualification](https://github.com/PeculiarVentures/piv-go/issues/128)

Hardware qualification also covered `5FC100`, `5FC10C`, `5FC123`, `5FC12F`,
`5FFF00`, `5FFF03`, `5FFF10`, and `5FFF11`. These objects support authenticated
writes and clears, exact readback without PIN verification, and `6A82` reads
when empty. A write without management-key authentication returns `6982`.
On the same card, `PUT DATA` to `0100`, `0102`, `0500`, `6010`,
`6011`, `6030`, `9000`, `7E`, and `7F61` returned `6982` before management-key
authentication and `6A80` afterward.

The 5.4.3 PUT DATA limit is 3072 bytes, counting the assembled command data
and one byte when the final APDU includes `Le`. The command data includes the
`5C` selector TLV, the full `53` TLV and any trailing bytes. Oversized commands
return `6700` before selector, object and management-key checks. The physical
card rejects the fragment that crosses the limit. The simulator checks the
assembled command, so both return `6700` on the final APDU when that fragment
crosses the limit.

The SDK includes `Le` in the final APDU. With a three-byte selector, it can
write a 3066-byte `53` TLV. A 3067-byte TLV requires a chain without `Le`.
With the SDK's uncompressed certificate encoding, a 3053-byte DER certificate
fits and a 3054-byte DER certificate receives `6700`. A rejected replacement
leaves the previous value readable on the same connection and after reopening.
When a write with trailing bytes fits within the limit, the device stores only
the declared `53` TLV.
[5.4.3 PUT DATA qualification](https://github.com/PeculiarVentures/piv-go/issues/142)

Seed the writable objects with `sim.Spec.Objects` in Go or the `objects`
map in a JSON specification passed to `piv sim create --from`. Include the
complete `53` TLV in each value. Earlier 5.4.3 version 3 snapshots open with
newly modeled objects empty and can still read objects already stored above
the new write limit. The example seeds one PIN-protected object and one object
that can be read without PIN verification.

```json
{
  "model": "yubikey-5c-nfc-5.4.3",
  "objects": {"5fc103": "5303010203", "5fff02": "5303010202"}
}
```

### YubiKey 5.4.3 PIV reselection

On the 5.4.3 profile, selecting PIV while PIV is already selected preserves
PIN Once and management-key authorization. Switching through OTP or
Management or resetting the card clears both authorizations.

On a physical YubiKey 5C NFC 5.4.3 over USB, both the 9-byte AID
`A00000030800001000` and the 11-byte AID `A000000308000010000100` preserved
authorization on repeat SELECT with and without `Le=00`. In separate sessions,
PIN verification allowed a P-256 signature with a PIN Once key and a read of
populated object `5FC109`. Management-key authentication allowed a CHUID
write and readback. Switching through OTP or Management and resetting the
PC/SC session made all three operations return `6982` on return to PIV.

For a PIN Always key on the same firmware, VERIFY allowed one signature
after one or two repeated PIV SELECTs or a SELECT of an unknown AID that
left PIV active. A second signature returned `6982`. GET VERSION consumed
the pending verification, so a subsequent PIV SELECT followed by signing
also returned `6982`.

The remaining hardware qualification covers physical 5.7.3 and 5.7.4.
[PIV reselection qualification](https://github.com/PeculiarVentures/piv-go/issues/127) ·
[5.7.4 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117)

### YubiKey credential authorization

The NEO 3.4.9, YubiKey 4.2.8, and YubiKey 5C NFC 5.4.3 profiles preserve
previously verified PIN Once authorization after a PIN unblock request with
an incorrect PUK, including when the PUK becomes blocked or was already
blocked. YubiKey 4.2.8 also preserves it after an incorrect PIN VERIFY,
including after PIN exhaustion and a subsequent blocked response.
On 4.2.8 and 5.4.3, a successful PIN change or PIN unblock preserves
previously verified authorization. These two models also preserve it when
CHANGE PIN rejects an incorrect current PIN, including after PIN exhaustion.
On 5.4.3, an incorrect PIN VERIFY clears authorization. NEO clears
authorization after a successful PIN change or unblock and after CHANGE
PIN rejects the current PIN. These session transitions were measured with
disposable signing keys on the corresponding physical cards.

The operation still updates the presented credential's retry count and
applies a successful credential change. The three-attempt comparison
returned `63C2`, `63C1`, then `6983` for successive wrong presentations.
All-padding credential attempts used by the managed reset follow the same
firmware-specific PIN Once transitions. A session that has not verified
the PIN retains its existing authorization state. Each measured operation
consumes a pending PIN Always verification. A PC/SC session reset clears
authorization, and a blocked PIN or PUK presentation still returns `6983`.
The 5.7.x profiles await separate firmware-specific qualification.
[Credential authorization qualification](https://github.com/PeculiarVentures/piv-go/issues/138)

For short APDUs without `Le`, the three qualified firmwares return `6A80`
when PIN VERIFY contains neither zero nor eight data bytes, or when CHANGE
PIN, CHANGE PUK, or PIN unblock contains fewer or more than 16 bytes. These
refusals preserve credential values and retry counters. An incorrectly sized
VERIFY for a blocked PIN returns `6983` on NEO and 4.2.8 and `6A80` on 5.4.3.
PIN Once authorization survives length errors on NEO and 4.2.8. On 5.4.3,
it also survives a one-byte VERIFY, but the other measured VERIFY length
errors clear it. Malformed CHANGE PIN, CHANGE PUK and unblock lengths preserve
PIN Once on all three profiles.

CHANGE PIN and CHANGE PUK with an all-`FF` current field spend one attempt
on the corresponding reference with either an all-padding replacement or
a normally formatted replacement. They return `63C2` from the factory counter.
CHANGE PIN clears PIN Once on NEO and preserves it on 4.2.8 and 5.4.3. CHANGE
PUK preserves it on all three models. The stored credentials remain usable.

On 5.4.3, CHANGE PIN, CHANGE PUK, and PIN unblock check the current PIN or PUK
before rejecting a replacement shorter than six bytes after removing padding.
A wrong current credential spends an attempt and can block that reference.
A correct current credential restores its retry counter and the short
replacement returns `6A80`. The stored values remain usable. A rejected
unblock leaves a blocked PIN blocked and a verified session retains PIN Once
authorization for these refusals.

The measured VERIFY forms with `P2=00`, either empty or containing eight
padded PIN bytes and without `Le`, return `6A88` on NEO and 5.4.3 and
`6A80` on 4.2.8. They preserve PIN Once authorization and retry counts,
consume PIN Always verification, and leave the connection usable. Empty
PUK VERIFY (`00 20 00 81`) returns `6A88` on 5.4.3 without spending an attempt.

On NEO, a successful P-256 signature with a PIN Once or PIN Never key
preserves pending PIN Always verification. The following PIN Always
signature succeeds once, and another returns `6982`. PIN Never signing
without prior VERIFY cannot establish authorization. GET VERSION and
GET RESPONSE consume the pending verification. An RSA-2048 PIN Once
signature requiring GET RESPONSE therefore leaves the next PIN Always
signature unauthorized.

The 5.4.3 GET METADATA forms without `Le` and with short `Le=00` return
identical metadata for PIN, PUK, populated key slots `9A` and `9C`, and F9. The
physical F9 response used continuation framing, which the SDK followed to
retrieve the complete metadata.
[Additional credential response qualification](https://github.com/PeculiarVentures/piv-go/issues/139)

### YubiKey SET PIN RETRIES

The NEO 3.4.9, YubiKey 4.2.8, and YubiKey 5C NFC 5.4.3 profiles support
SET PIN RETRIES (`00 FA <PIN attempts> <PUK attempts>`). The operation
requires both PIN verification and management-key authentication for a
well-formed request. If either authorization is missing, it returns `6982`.

The NEO profile accepts retry limits from 1 through 127, including in
`sim.Spec.Retries`. The 4.2.8 and 5.4.3 profiles support the documented
positive range from 1 through 255. The physical comparison included
17 PIN attempts and 19 PUK attempts on all three cards. An empty VERIFY
after reconnecting and failed PIN and PUK attempts saturated their retry
status at `63CF`. The 5.4.3 GET METADATA response reported the exact limits
and remaining counts.

A successful command restores the factory PIN and PUK and sets each
credential's maximum and remaining attempts to the requested value. The
new limits survive reconnecting and reopening the saved card. On an
immediate repeat without another PIN verification, NEO returns `6982`;
4.2.8 and 5.4.3 return `9000`.

On a physical NEO, an invalid PIN retry limit (`0`, `128`, or `255` in the
comparison) returned `6F00` and preserved both credentials and counters.
PIN verification remained valid for PIN Once operations and an immediate
retry with valid limits. A PIN Always signature required fresh verification.
With a valid PIN limit and an invalid PUK limit, the card returned `6F00`
after restoring the factory PIN and applying its requested limit, clearing
PIN verification. The PUK and its counter were preserved. The new PIN and
limit survived reconnecting.

`piv sim restore` recovers the saved initial credentials and limits.
Snapshots with changed limits may require a build that supports SET PIN
RETRIES to reopen.

All three cards accepted short `Le=00`. With one command-data byte
`00`, NEO and 4.2.8 returned `9000`. The 5.4.3 card returned `6A80`
before checking authorization and preserved both configured references.
With 2, 3, 8, or 16 command-data bytes, 5.4.3 returned `6982` without
authorization and `9000` with both authorizations. Zero retry limits on
4.2.8 and 5.4.3 remain pending separate simulator support.

These responses were measured on the three corresponding physical cards.
The 5.7.3 and 5.7.4 SET PIN RETRIES behavior awaits firmware-specific
qualification.
[Yubico command framing](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/set-pin-retries.html) ·
[Yubico retry-count range](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Piv.Commands.SetPinRetriesCommand.html) ·
[Retry-limit qualification](https://github.com/PeculiarVentures/piv-go/issues/96) ·
[5.7.4 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117)

### YubiKey PIV factory reset

All five YubiKey models support the SDK's managed `yubikey.Adapter.ResetToken`
flow after selecting PIV. The adapter exhausts the PIN with eight `FF` bytes
in VERIFY and the PUK with sixteen `FF` bytes in RESET RETRY COUNTER, then sends
`00 FB 00 00`. These deliberate invalid presentations consume retries. Ordinary
PIN and PUK changes retain their existing value validation.

RESET returns `6985` until both credentials are blocked. Success returns `9000`,
clears all mutable user keys, certificates and data objects, and restores PIN
`123456`, PUK `12345678`, and three attempts for each. The factory management
key uses 3DES on NEO, 4.2.8 and 5.4.3, and AES-192 on 5.7.3 and 5.7.4.
The selected PIV applet remains usable with PIN and management authorization
cleared. The serial, reader identity and synthetic attestation CA are preserved.
[Yubico RESET command](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/reset-piv.html) · [Factory credential defaults](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html) · [Attestation persistence](https://docs.yubico.com/yesdk/users-manual/application-piv/attestation.html)

The reset preflight reads OCC metadata at `F7/96`. The NEO and 4.2.8 profiles
return `6D00`, and the three YubiKey 5 profiles return `6A88`, matching their
modeled absence of an OCC reference.

Factory reset restores the model's retry defaults even when `Spec.Retries`
configured different initial limits. A reset card can be reopened and used
normally. `RestoreInitial` and `piv sim restore` recover the saved initial
credentials, limits and seeded contents.

The CLI exposes the managed reset through `setup reset` with both virtual
card selectors. Use `--dry-run` to inspect the operation and confirm the
prompt or pass `--yes` to run it.

```sh
piv --sim-store "$LAB" --sim-id "$ID" setup reset --yes
piv sim restore --store "$LAB" --id "$ID" --confirm-id "$ID"
```

The restore command recovers the saved initial state after the reset.

The 28 December 2026 USB comparison covered NEO 3.4.9, YubiKey 4.2.8 and
YubiKey 5C NFC 5.4.3. Both all-padding presentations returned `63C2`, `63C1`,
`6983`, then `6983` again after exhaustion. RESET returned `6985` with neither
credential blocked and with only PIN or only PUK blocked. It returned `9000`
with both blocked. An immediate empty VERIFY returned `63C3` without selecting
PIV again. The cards ignored `P1=01`, `P2=01`, and short `Le=00` or `Le=01`.
NEO and 4.2.8 also ignored a one-byte reset payload. The 5.4.3 card rejected
that payload with `6A80` regardless of PIN and PUK state.
On 5.4.3, `5FFF01` and F9 metadata were identical after reset, and a newly
generated P-256 key attested against the original CA certificate. Reset
behavior on 5.7.3 and 5.7.4 is derived from this comparison and Yubico's
documentation, pending measurements on those exact versions.

### Hardware-qualified YubiKey crypto

The 16 December 2026 comparison used NEO 3.4.9, YubiKey 4.2.8, and
YubiKey 5C NFC 5.4.3 over USB.

- NEO retains PIN Once authorization across repeat SELECT PIV and a PIV →
  OTP → PIV round trip. Reinsertion and restore start a fresh session.
- GENERAL AUTHENTICATE with a peer public point in tag `85` returns the
  P-256 shared secret on all three models and P-384 on 4.2.8 and 5.4.3.
- Private-key import uses the existing management authentication. The two legacy
  models also support generation and certificate writes, reads and clears.
  NEO uses four primary slots. YubiKey 4 includes retired slots. The SDK's
  RSA-generation guard for YubiKey 4.2.8 still applies. Native key delete
  returns `6D00` on all three models.
  [Yubico key import reference](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/import-asym.html)

  Follow-up hardware checks confirmed managed P-256 generation and
  certificate installation in every user slot on both legacy cards.
  [Hardware checks](https://github.com/PeculiarVentures/piv-go/issues/92)
  The SDK stores the generated public key in `5FFF00 | slot`, independently
  of the certificate. Both legacy models expose PIV data objects `5FFF00`
  through `5FFFFF`, including the attestation selector `5FFF01`. NEO also
  exposes certificate storage at `5FC10D` through `5FC120` and supports
  private-key operations in its four primary slots. Reading an absent object
  in these ranges returns `6A82`. Management-authenticated writes and clears
  return `9000`, and unauthenticated writes return `6982`.

  Hardware tests verified management-authenticated write, readback, and clear
  at `5FFF02` on both cards and at `5FFF82`, `5FFF95`, `5FC10D`, and `5FC120`
  on NEO. The models apply that storage behavior across the corresponding
  selector ranges.
- In the qualified P-256 models, a request with tag `81` and omitted
  `82`, or with an empty `81`, returns `9000`. An empty `7C` returns
  `6A80`. NEO also accepts a 33-byte digest. The traces qualify these
  status words. The model emits an ordinary DER signature, treating an empty
  digest as zero and taking the first 32 bytes of the 33-byte NEO digest.
- For successful RSA-2048 operations, 4.2.8 and 5.4.3 cycle through
  first-fragment sizes from the traces. The cycle starts on each connection
  and covers one and two GET RESPONSE commands. It provides reproducible
  coverage of observed fragment patterns. NEO retains fixed fragmentation.
  The client reconstructs the same complete signature in every case.

### YubiKey CHUID and private operation responses

NEO 3.4.9 and YubiKey 4.2.8 accept CHUID writes to `5FC102` after
management-key authentication and return `6982` without it. The stored value
can be read after reconnecting. An authenticated `53 00` clears the object,
and a subsequent read returns `6A82`.

The USB comparison checked empty-slot signing before and after PIN verification.
P-256, RSA-1024, and RSA-2048 requests returned `6B00` in all four NEO slots.
The same algorithms and P-384 returned `6A80` in all 24 user slots on
4.2.8 and 5.4.3. PIV GET VERSION succeeded after each refusal.

On physical 5.4.3, P-256 and P-384 agreement returned `9000` with the empty
response field `82` before the peer field `85`, after it, or omitted.
All three forms produced the independent host's agreement result.
An empty supported slot or a request whose algorithm differed from the stored
key returned `6A80`, and a subsequent valid agreement still succeeded.
The 5.7.3 and 5.7.4 profiles apply these P-256/P-384 agreement responses as
derived coverage pending measurements on the exact firmware.
[Object and slot response qualification](https://github.com/PeculiarVentures/piv-go/issues/110) ·
[5.7.4 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117)

### YubiKey private-key import

The qualified profiles accept the following imports through the managed SDK.

| Model | RSA-1024 and RSA-2048 | P-256 | P-384 |
| --- | --- | --- | --- |
| NEO 3.4.9 | Four primary slots | Four primary slots | Unavailable |
| YubiKey 4.2.8 | All 24 user slots | All 24 user slots | All 24 user slots |
| YubiKey 5C NFC 5.4.3 | All 24 user slots | All 24 user slots | All 24 user slots |

RSA import uses the SDK's chained short APDUs and the existing CRT decoder.
ECDSA import accepts a fixed-width scalar for the selected curve. The simulator
validates the complete key and policy fields before replacing a slot. Imported
keys retain their public key and signing behavior after reconnecting and reopening
the saved card. Legacy cards expose the SDK's standalone public-key object, and
5.4.3 exposes native metadata with imported origin.

The 28 December 2026 USB comparison imported RSA-1024 and RSA-2048 into
all four NEO slots and all 24 slots on each of 4.2.8 and 5.4.3. It also
imported P-384 into all 24 slots on 4.2.8 and 5.4.3. The SDK read the public
key after reconnecting and verified a signature for each of the 152 imports.

On NEO, after management authentication, raw import of P-384 into a primary
slot returns `6A80`. Import into a retired slot `82–95` also returns `6A80`
for P-256, P-384, RSA-1024 and RSA-2048.
Intermediate RSA import frames return `9000` before the final `6A80`.
Generation in a retired slot returns `6B00`, and P-384 generation in a primary
slot returns `6A80`. Before management authentication, the tested commands
return `6982` as their final status. The comparison verified the existing key
and connection still worked after these refusals. The SDK applies its existing
NEO slot and P-384 guards and its YubiKey 4.2.8 RSA generation guard before
those key operations.
[Hardware import scope and NEO response measurements](https://github.com/PeculiarVentures/piv-go/issues/95)

The simulator rejects malformed import payloads with `6A80` and preserves
the existing slot. During physical-card review, some malformed tag or length
requests on NEO 3.4.9 were rejected and left the previous private key unusable.
Some incomplete requests returned success on physical cards. Follow-up
qualification will establish the status and slot state for each tested firmware.
[Malformed import qualification](https://github.com/PeculiarVentures/piv-go/issues/113)

### Hardware-qualified YubiKey profiles

The USB CCID comparisons on 15 December 2026 used the same synthetic CHUID and
certificate on both physical cards and their paired emulators. Both cards
returned the PIN counter on empty VERIFY immediately after a successful PIN
verification or change. The models return the same counter, so the
SDK reports `Verified=false`. The empty probe does not establish signing
authorization. PUK counters remain unknown to the SDK on both models.

Both cards returned `63C2 → 63C1 → 6983` on successive attempts with
well-formed wrong PIN or PUK values during PIN verification, PIN change, PUK
change, and PIN unblock. NEO also accepted a valid PUK change and a PIN
unblock with the new PUK.

Both cards returned `6D00` on PIV GET SERIAL and OCC GET METADATA. For the
serial, the adapter selects OTP, reads a four-byte number, and reselects PIV.
The model uses the instance's synthetic serial and a synthetic OTP status
with the observed response length and version prefix. The PIV SELECT response
includes the two AID components observed in the physical FCI. See the
[Yubico OTP status format](https://docs.yubico.com/yesdk/users-manual/application-otp/otp-commands.html).

Follow-up reads on NEO 3.4.9 and YubiKey 4.2.8 returned `6A82` for these
empty standard objects. Both models return the same status and keep the
connection usable for later reads, including a stored certificate.

- Selectors probed by `piv diag object list` are `5FC107`, `0101`, `0100`,
  `0102`, `0500`, `6010`, `6011`, `3001`, `6030`, and `9000`.
- Additional selectors are `5FC103`, `5FC104`, `5FC106`, `5FC108`, `5FC109`,
  `5FC10C`, `5FC121`, `5FC122`, and `5FC123`.

See the [object diagnostic hardware evidence](https://github.com/PeculiarVentures/piv-go/issues/104).

For the 501-byte certificate object, the measured payload lengths and status
words were:

| Model | Initial `Le=00` | Initial `Le=10` (16 bytes) |
| --- | --- | --- |
| NEO | 253 / `61F8` → 248 / `9000` | 253 / `61F8` → 248 / `9000` |
| YubiKey 4 | 254 / `61F7` → 247 / `9000` | 16 / `61FF` → 255 / `61E6` → 230 / `9000` |

### YubiKey NEO applet identity and Management

The NEO profile keeps device firmware `3.4.9`, OTP status `3.4.1`, and
PIV applet version `1.0.4` distinct. OTP SELECT and STATUS use the same
version prefix. The serial fallback selects OTP and returns to PIV without
selecting Management.

Management SELECT returns `DFU enabled - FW version 3.4.9`, and READ CONFIG
returns `6D00`. Once Management is selected, ordinary PIV and OTP SELECTs
return `6D00` without `Le` and `6700` with short `Le=00`. Closing and opening
the virtual connection preserves this Management selection. Repeated
Management SELECTs return the banner and retain the original applet.

The exact raw deselect command `A4 04 00 08` restores the applet selected
before Management. It returns `6E00` for no applet, `6D00` for PIV, and
`9000` for OTP. A repeated deselect returns the same status for the restored
applet. Reinserting the virtual card starts a fresh session, matching PC/SC
card reset. Both recovery paths allow PIV and OTP selection again.
[NEO identity and Management qualification](https://github.com/PeculiarVentures/piv-go/issues/101)

### Legacy YubiKey management-key rotation

The NEO 3.4.9 and YubiKey 4.2.8 profiles support the managed SDK's 3DES
management-key rotation. SET MANAGEMENT KEY uses `00 FF FF FF` with the
algorithm byte and the 24-byte key in tag `9B`. The current management key
must be authenticated before replacement. A successful rotation persists
the new key, so it can authenticate after reopening the card. The previous
key is rejected. Refused commands preserve the current key.

These profiles accept 3DES management keys. The SDK applies its firmware
guard before an AES rotation, and the simulator also rejects raw AES
replacements. The modeled rotation uses `P2=FF`.
The 29 December 2026 USB comparison confirmed `6982` for a valid
unauthenticated rotation on both cards. AES replacement, an invalid tag,
incorrect key length, empty data, and `P2=00` returned `6A80` before and
after management authentication. Both cards accepted short `Le=00` and
`Le=01` and retained management authorization after a successful rotation
or a malformed replacement. The new key authenticated after reconnecting,
and the previous key returned `6982`.

An AES GENERAL AUTHENTICATE challenge returned `6B00` on NEO and `6A80`
on 4.2.8. These algorithm refusals preserved management authorization.
A wrong 3DES challenge answer returned `6982` and cleared it.
[Management-key rotation scope](https://github.com/PeculiarVentures/piv-go/issues/97)

### YubiKey 4 credential refusals

The YubiKey 4 model exercises the adapter's qualified refusal path
on the basic channel. A credential mutation with the wrong current PIN or PUK
and three attempts remaining returns `63C2`. The adapter checks the direct
`04 02 08` version response in the same transaction and can report `piv.Refused`. The
target credential remains unchanged, and the presented credential loses an
attempt. Inspect retry counters before making another attempt. The passive
PUK probe reports unknown even though a simulator instance tracks the PUK
counter internally. See the [hardware qualification](releases/v0.9.0.md#qualification).

The YubiKey 4 model exercises the qualified `ReadDeviceInfo` round trip
through the Management applet. READ CONFIG carries the same synthetic
serial as OTP and the one-byte `3F` USB masks observed on the physical card.
The firmware version comes from the Management SELECT banner and the PIV
applet version comes from PIV GET VERSION. The sample contains no form-factor
or FIPS masks. Reselecting PIV clears the session's authorization. See the
[device information qualification](architecture.md#device-information-qualification).

### Modeled APDUs

| Exchange | SafeNet Fusion | YubiKey NEO | YubiKey 4 |
| --- | --- | --- | --- |
| SELECT (`A4`) | PIV, admin on channel 1, and vendor selection on channel 2 | PIV, OTP, and Management with explicit deselect recovery | PIV, OTP and Management |
| GET DATA (`CB`) | Bound public objects and mirrors, CHUID, label and admin metadata | Bound public objects and CHUID | Bound public objects and CHUID |
| Vendor identity | SafeNet serial (`82 CA 01 04`) | PIV version (`FD`) and OTP serial fallback (`00 01 10 00`) | PIV version (`FD`), OTP serial fallback, and Management READ CONFIG (`1D`) |
| Metadata | SafeNet admin selectors `FF8180`, `FF8181`, and `FF840B` | PIV and OCC metadata (`F7`) report unsupported | PIV and OCC metadata (`F7`) report unsupported |
| VERIFY (`20`) | Card PIN and passive counter | Card PIN and passive counter. Passive PUK reports unavailable | Card PIN and passive counter. Passive PUK gives `6A80` |
| CHANGE REFERENCE (`24`) | PIN and PUK | PIN and PUK | PIN and PUK |
| RESET RETRY COUNTER (`2C`) | PIN unblock with test PUK | PIN unblock with test PUK | PIN unblock with test PUK |
| GENERATE ASYMMETRIC KEY PAIR (`47`) | Fusion generates RSA-2048, P-256, and P-384 keys in the four primary slots. RSA-1024 returns `6A80` after management authentication | | |
| GENERAL AUTHENTICATE (`87`) | AES-128 management-key challenge and response. Fusion also supports RSA and ECDSA signing with generated and imported keys after PIN verification | | |
| PUT DATA (`DB`) | Authorized writes and clears for modeled public cells, including chained commands. Fusion also supports P-256 parameter setup, component-wise key import, independent `7F48` private and `7F49` public clears and an AES-128 management key update at `FF840B` | | |
| GET RESPONSE (`C0`) | Follows pending responses on channel 0 | Follows pending responses on channel 0 | Follows pending responses on channel 0 |

The YubiKey models also support [PIV factory reset](#yubikey-piv-factory-reset).

Fusion accepts an authorized empty CCC clear at `5FC107` with `9000`.
Reading the empty CCC returns `6A80` on Fusion.
Fusion also reports `6A82`
for the nine two-byte selectors in `piv.KnownObjects()`, so
`diag object list` shows them as absent. An unrecognized selector still
returns a simulator error. See the [Fusion reset traces](safenet-fusion.md#simulator-reset-behavior).

A successful VERIFY establishes session authorization. The qualified
YubiKey profiles apply the firmware-specific
[credential authorization transitions](#yubikey-credential-authorization).
The empty VERIFY probe preserves PIN Once authorization and consumes any
pending PIN Always authorization.

Chained PUT DATA accepts both the standard final APDU with no `Le` and the
form emitted by the PIV client with `Le`. [NIST SP 800-73-5 Part 2, §§3.2–3.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf#page=23).

An unmodeled exchange returns a simulator error. Tests can use
`simtest.New` to check for these errors and for unused planned faults during
cleanup.

`sim.FaultReplyStatus` returns the supplied `Fault.SW` as a card reply once
a modeled handler and validation complete. It discards the handler's changes
and response data. Use terminal ISO 7816 warnings or errors (`62xx`–`6Fxx`,
excluding `6Cxx`). Target `CommandPutDataFinal` for a chained write. Chain
acknowledgments, GET RESPONSE, and length corrections follow the usual framing
rules. Only validated application replies count toward the fault occurrence.
Check `Device.Problems()` for unmodeled commands and unused faults.
Events include the four wire header bytes when available and a typed reason
for `ErrUnmodeled` exchanges, without command data or underlying error text.

Secure Messaging and virtual system PC/SC readers are outside this release's
scope.

## Add a model or vendor driver

Model constructors and command handlers live in the internal
[SafeNet Fusion](../emulator/sim/internal/fusion) and
[YubiKey](../emulator/sim/internal/yubikey) packages. Each model pairs its
card definition with a driver configured for that model. The simulator's
connection handles APDU framing, faults, publication and events. The
[driver interface](../emulator/sim/internal/driver/driver.go) is internal.

1. For a new firmware version, add a definition to the existing vendor
   package. Pass the firmware into the constructor so version responses and
   applet selection agree. Add a driver parameter and a handler there when
   the firmware changes command behavior.
2. Give each difference a source and scope. Mark measurements as `hardware`,
   behavior carried over from another version as `derived`, and simulator
   fixtures as `synthetic`. Add a test and update the model coverage table.
3. For a new vendor, define its models and implement `Driver` in a new
   package. Add its `Models()` to the
   [registry](../emulator/sim/internal/vendors/vendors.go). The SDK adapter
   has its own registration and tests.

`Route` classifies the APDU before faults are matched and picks a handler for
the assembled command. It controls chaining, including whether a verified
PIN carries from the first frame. Use the shared PIV helpers for standard
commands and define any vendor-specific variants in the vendor package.

`Boundary` manages session state when the outermost transaction begins or
ends, a frame is rejected, the connection is damaged, or the card is reset.
It also sees intermediate chain acknowledgments, continuations and assembled
commands. Return an instruction byte to discard a pending chain for that
instruction. Fusion uses this hook to clear import preparation and its
transaction-specific authentication context. The YubiKey models need no
vendor-specific boundary transitions.

Use `NewState` to initialize model-specific state, `Provision` to seed slot
keys, and `ValidateState` to check both staged changes and reopened cards.
For additional persisted fields, the driver can use `State.Vendor` and
validate its encoding. Treat reference data in a handler's input as
read-only and replace or copy it before changing it. The engine can discard
the staged changes on a reply fault or publication failure. The six built-in
models keep their v3 snapshot representation.
