# Offline PIV emulator

The emulator exposes virtual cards to the same `piv.Client` and vendor adapters
used with physical cards. Applications can use the library without PC/SC or
cgo. The [virtual CLI mode](CLI.md#work-with-a-virtual-card) exercises the same
commands with a saved virtual card. Module APIs under `emulator/catalog`,
`emulator/store`, `emulator/sim`, and `emulator/replay` are experimental.

## Create a test card

Use the `emulator/catalog`, `emulator/sim`, and `emulator/store` packages from
this module. The test owns its repository and controls the lifetime of each
device and connection.

```go
image, err := catalog.Builtin().Image("fusion-public@1")
if err != nil {
    t.Fatal(err)
}
credentials, err := sim.NewTestCredentials(image)
if err != nil {
    t.Fatal(err)
}
repo := store.NewMemory()
device, err := sim.Create(t.Context(), repo, "test-card", image, credentials)
if err != nil {
    t.Fatal(err)
}
t.Cleanup(func() {
    if err := device.Close(); err != nil {
        t.Error(err)
    }
})
connection, err := device.Connect()
if err != nil {
    t.Fatal(err)
}
client := piv.NewClient(connection)
if err := client.Select(); err != nil {
    t.Fatal(err)
}
if err := client.VerifyPIN(credentials.PIN()); err != nil {
    t.Fatal(err)
}
if err := device.Problems(); err != nil {
    t.Fatal(err)
}
```

Pass `device.Info().ReaderName` to `adapters.WithReaderName` to resolve the
ordinary vendor adapter. Change the returned `ImageSpec` to seed an independent
instance with different data objects or retry counts. `catalog.ProfileInfo`
enumerates supported cells and their formats. Artifacts can initialize multiple
cells or devices independently. A profile can also map two wire addresses to
one cell so that writes through either address change the same object.

## Save or restore a card

On macOS and Linux, `store.OpenDir` opens a private filesystem repository.
`sim.Open` reopens a previously created ID and resolves its profile from the
catalog compiled into the current build. A version 2 snapshot stores the
profile ID, image ID, card identity, initial state and current state. A profile
fix applies on the next open, provided the saved state remains compatible.
The image ID is metadata, so a custom image can reopen without a catalog entry
of its own.

Opening a card requires a known snapshot version and profile, valid state for
that profile, and an exact match with the bytes the simulator would write.
The file store's checksum also detects accidental changes to the saved contents.
Version 1 snapshots from older releases cannot be opened or migrated. Recreate
those cards with `piv sim create` and a new ID, or `sim.Create` in Go tests.

Close devices when finished so other processes can open their IDs. A device
allows one active connection in this release. Closing a connection preserves
the device session. `Reinsert` clears the session, and `RestoreImage` replaces
the saved state with the original image and clears the session. `RestoreImage`
requires all connections to be closed.

The file store publishes complete revisions atomically and supports recovery
after process termination. A directory sync failure after publication reports
degraded durability. An unknown publication result requires reopening and
checking the state before retrying an operation. The store is intended for
synthetic test credentials on private local filesystems. Its files are not
encrypted and it makes no guarantee about sudden power loss.

## Profile coverage

| Image | Selection and reads | Credential and object changes |
| --- | --- | --- |
| `fusion-public@1` | Empty SafeNet Fusion card with synthetic label and serial, SafeNet admin metadata and shared certificate and CHUID views | PIN and PUK changes, PIN unblock, AES-128 management authentication and rotation, initialization, primary slot key generation, component-wise key import, signing, certificate management, slot resets and full token reset |
| `split-public@1`, `split-mirror-only@1` | Synthetic SafeNet profile with independent standard and mirror views, including a mirror-only image | PIN verification, PIN and PUK changes, PIN unblock, AES-128 management authentication, and writes and clears of bound public cells |
| `neo-public@2` | YubiKey NEO firmware `3.4.9`, PIV applet `1.0.4`. PIV and OTP selection, serial fallback, slots, CHUID and passive PIN/PUK status | PIN verification, PIN and PUK changes, and PIN unblock with the PUK |
| `yubikey4-public@2` | Ordinary YubiKey 4, firmware and PIV applet `4.2.8`. PIV, OTP and Management selection, serial fallback, slots, CHUID, and passive PIN/PUK status | PIN verification, PIN and PUK changes, and PIN unblock with the PUK |
| `yubikey5c-nfc-5-4-3-public@1` | YubiKey 5C NFC 5.4.3. PIV serial and native PIN, PUK, management key and slot metadata | PIN and PUK changes and unblock, management authentication and rotation, public object writes, key generation in user slots |
| `yubikey5c-nfc-5-7-3-public@1` | Non-FIPS YubiKey 5C NFC 5.7.3. Same read paths as 5.4.3 with a distinct firmware and default management algorithm | Same credential and public object workflows, plus additional generation algorithms and native deletion |
| `neo-crypto@1` | NEO 3.4.9 with generated test keys and certificates in three primary slots | RSA and ECDSA signing with the slot's default PIN policy |
| `yubikey4-crypto@1` | YubiKey 4.2.8 with generated test keys and certificates in four primary slots | RSA and ECDSA signing with the slot's default PIN policy |
| `yubikey5c-nfc-5-4-3-crypto@1` | Original 5.4.3 P-256 signing image | 5.4.3 credential and public object workflows, plus P-256 signing |
| `yubikey5c-nfc-5-4-3-crypto@2` | 5.4.3 signing image with empty user slots | 5.4.3 key generation and certificate storage, plus RSA and ECDSA signing |
| `neo-crypto@2` | NEO 3.4.9 with synthetic slot fixtures and PIN authorization that survives SELECT | RSA and ECDSA signing, P-256 ECDH and import, key generation and certificate writes in the four primary slots |
| `yubikey4-crypto@2` | YubiKey 4.2.8 with synthetic slot fixtures | RSA and ECDSA signing, P-256/P-384 ECDH, P-256 import, key generation and certificate writes in primary and retired slots |
| `yubikey5c-nfc-5-4-3-crypto@3` | 5.4.3 crypto image with empty slots | 5.4.3 signing and slot workflows, plus P-256/P-384 ECDH and P-256 import |
| `yubikey5c-nfc-5-7-3-crypto@1` | Non-FIPS 5.7.3 signing image with empty user slots | 5.7.3 key generation, deletion and certificate storage, plus RSA, ECDSA and Ed25519 signing |
| `yubikey5c-nfc-5-7-4-crypto@1` | Ordinary non-FIPS 5.7.4 with empty user slots, native metadata, and two Management configuration pages | Extended key generation and native deletion, plus the shared YubiKey 5 signing model |
| `yubikey5c-nfc-5-7-4-crypto@2` | Ordinary non-FIPS 5.7.4 with hardware-checked generated and imported key metadata | 5.7.4 key lifecycle, plus X25519 agreement and import of P-256, Ed25519, X25519, RSA-3072, and RSA-4096 |

For credential-only comparisons with NEO and YubiKey 4, use the public
`@2` images. For signing and key management, use the updated crypto images.

### SafeNet eToken Fusion

Create a new `fusion-public@1` card to start with empty certificate slots and
no CHUID. The card has a synthetic label and serial for discovery. Initial
retry counts are five for PIN and PUK and sixteen for the management key.
Tests can supply certificates and CHUID through `ImageSpec.Cells` and seed
normal or blocked credentials through `ImageSpec.Retries`.

The updated Fusion profile reports the `v4.00` admin version, a representative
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

Create a new card to start with the empty Fusion image. Use `RestoreImage` to
return a saved instance to its own starting state.

Through the SafeNet SDK, Fusion supports `InitializeToken` with CHUID
provisioning and container cleanup, `ResetSlot` for all four primary and
20 retired slots, and [full token reset](#fusion-token-reset).
After management authentication, clearing an observed generation container's
`7F48` or `7F49` object and clearing a PIV certificate or mirror update
separate parts of the virtual state. `ImageSpec.FusionGeneration` can seed
two boolean presence markers per vendor object ID for tests. Each successful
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
separate algorithm comparison used `9D`. The compiled Fusion profile supplies
the mirror mappings when a card is created or opened.

For an imported RSA-3072 key, a valid extended GENERAL AUTHENTICATE with
`Lc=394` leaves the simulated connection unusable and returns a transport
error without a status word. The SafeNet runtime sends this request as two
short frames with `Lc=216` and `Lc=178`. The first returns `9000`, and the
second returns `6188` with 256 response bytes. GET RESPONSE returns the final 136 bytes and `9000`. The SDK
reassembles the response into a verifiable signature.

On a fresh Fusion image, a retired slot's standard certificate object and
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
present. Generated and synthetic presence states report `9D=55`. PIN verification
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

To exercise the card protocol, select PIV on a disposable `fusion-public@1`
device and call `safenet.Adapter.ResetToken` with the current AES-128
management key in the session and the current PUK in `ResetTokenParams`.
The SDK clears all 24 key containers and public objects, restores the
adapter's default PIN, PUK and management key, and authenticates with the
restored management key. Reopen the card to check the saved result.
Use `Device.Events()` to inspect selectors and status words. Leave raw
APDU logging disabled during reset because the SDK sends credentials
in command payloads.
The CLI's `piv sim restore` reloads the original image, including its
initial credentials and any seeded objects. It does not run this protocol.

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

### YubiKey 5C NFC profiles

Passive USB CCID readings of the 5.4.3 sample qualified SELECT PIV,
GET VERSION (`FD`), direct GET SERIAL (`F8`), and GET METADATA (`F7`).
The PIN and PUK records report their own limit and remaining attempts.
The management record reports 3DES by default. Empty slot metadata and
OCC metadata return `6A88`. OTP SELECT and STATUS return six-byte
responses with the firmware prefix. Public objects and the serial in the
images are synthetic.

The profiles fill the trailing OTP status bytes and the Management SELECT
text with synthetic values. On 5.4.3 and 5.7.3 the single READ CONFIG page
contains the firmware version, form factor, synthetic serial, and PIV-only
capability masks. The 5.4.3 sample reported additional fields and USB masks
of `033F`. The adapter uses READ CONFIG for the FIPS identity preflight on
relevant 5.7.3 and 5.7.4 operations.

New instances of the YubiKey 5 profiles require 6–8 bytes for stored PINs
and PUKs. PINs on all three versions and PUKs on 5.7.3 and 5.7.4 use ASCII
bytes. The 5.4.3 PUK can also use bytes `80`–`FE`, with `FF` reserved for
APDU padding in the emulator. Invalid replacements return `6985` on CHANGE REFERENCE
DATA. The model applies the same status when RESET RETRY COUNTER rejects
the proposed PIN. [Yubico PIN and PUK rules](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html) · [CHANGE REFERENCE DATA](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/change-ref.html)

Use `ImageSpec.Retries` to configure 1–255 attempts per credential. GET
METADATA returns the full limit and remaining count. The `63Cx` status
saturates at `63CF` for 15 or more attempts remaining. Each saved instance
keeps its resolved credential rules and limits. Create a new instance to
pick up the catalog's current rules. [Yubico PIV command behavior](https://docs.yubico.com/yesdk/users-manual/application-piv/commands.html)

The YubiKey 5 profiles model 3DES, AES-128, AES-192, and AES-256 management
authentication and rotation. The 5.4.3 profile defaults to 3DES and the
5.7.3 and 5.7.4 profiles default to AES-192. Use the management key from
the instance's synthetic credential kit. Management rotation models the no-touch form
(`P2=FF`). Slot policy values are stored as metadata.
[Yubico firmware guide](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html#piv-enhancements) · [SET MANAGEMENT KEY](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/set-mgmt-key.html)

| Firmware | Generation algorithms | Native deletion |
| --- | --- | --- |
| 5.4.3 | RSA-1024, RSA-2048, P-256, P-384 | `F6` with P1 `FF` returns `6D00` |
| 5.7.3 | RSA-1024, RSA-2048, RSA-3072, RSA-4096, P-256, P-384, Ed25519, X25519 | `F6` with P1 `FF` clears the modeled key in a user slot |
| 5.7.4 | RSA-1024, RSA-2048, RSA-3072, RSA-4096, P-256, P-384, Ed25519, X25519 | `F6` with P1 `FF` clears the modeled key in a user slot |

The 5.7.3 model follows YubiKey Manager's 5.7.0 version check for these
algorithms and native deletion. The Technical Manual's command sections list
5.7.4. Exact 5.7.3 behavior awaits physical qualification. [YubiKey Manager 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py) · [Yubico PIV manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html#advanced-key-management-functions)

The public images store generated public metadata and slot state for the four
primary and twenty retired user slots. The native delete command clears the
key metadata and preserves the certificate and any separate public object
for the SDK to clean up. The simulator uses its own object and transport
limits. [Yubico GET METADATA format](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html)

### Hardware-qualified YubiKey 5.7.4

The 5.7.4 images represent an ordinary non-FIPS YubiKey 5C NFC that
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

Use `yubikey5c-nfc-5-7-4-crypto@2` for offline regression testing of the
full crypto run in retired slot `95`. New instances start with empty slots.
Version 2 snapshots created from the `@1` image resolve the `@1` profile.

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

The shared emulator core generates keys and signs with RSA-1024, RSA-2048,
RSA-3072, RSA-4096, ECDSA P-256, P-384, P-521, and Ed25519. P-521 is
available through the core. The YubiKey PIV profiles use these algorithms.

| Image | RSA | ECDSA | Ed25519 |
| --- | --- | --- | --- |
| `neo-crypto@1` | 1024 (`9D`), 2048 (`9C`) | P-256 (`9A`) | — |
| `yubikey4-crypto@1` | 1024 (`9E`), 2048 (`9C`) | P-256 (`9A`), P-384 (`9D`) | — |
| `yubikey5c-nfc-5-4-3-crypto@2` | 1024, 2048 | P-256, P-384 | — |
| `yubikey5c-nfc-5-7-3-crypto@1` | 1024, 2048, 3072, 4096 | P-256, P-384 | Yes |
| `yubikey5c-nfc-5-7-4-crypto@1` | 1024, 2048, 3072, 4096 | P-256, P-384 | Yes |
| `yubikey5c-nfc-5-7-4-crypto@2` | 1024, 2048, 3072, 4096 | P-256, P-384 | Yes |

The two legacy images generate new synthetic keys and matching certificates
for each card instance. Use the listed slots to sign immediately through
the SDK or CLI. Reopening and restoring the image preserve the same initial
keys and certificates. Slot metadata and key generation follow the legacy
public emulator paths. This keeps YubiKey 4.2.8's SDK RSA-generation guard
in effect. The YubiKey 5 crypto images use the existing generation and
certificate-write paths. X25519 generation is available on 5.7.3 and 5.7.4.

The SDK sends the complete host-encoded RSA representative for PKCS#1 v1.5
and PSS. The emulator accepts short command chains and supported extended
APDUs. P-256 and P-384 accept digests of 1–32 and 1–48 bytes respectively
and return DER signatures. Ed25519 signs the supplied message, including an
empty message. The 5.7.3 algorithm matrix follows the YubiKey Manager
version check and awaits hardware qualification for that firmware.
[Yubico AUTHENTICATE signing](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-sign.html)

Signing supports `Never`, `Once`, and `Always` PIN policies with touch
`Never`. `Once` requires a successful VERIFY with a PIN in the current
session. `Always` requires successful VERIFY immediately before signing.
For a chained command, that means before its first APDU. The authorization
belongs to that chain and expires when it completes or is abandoned.
[Yubico PIN and touch policies](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html)

Both repositories persist synthetic private keys as PKCS#8. File snapshots
store these keys without encryption under the store's private directory
and file permissions.

### Hardware-qualified YubiKey crypto

The 16 December 2026 comparison used NEO 3.4.9, YubiKey 4.2.8, and
YubiKey 5C NFC 5.4.3 over USB. Create new instances from `neo-crypto@2`,
`yubikey4-crypto@2`, or `yubikey5c-nfc-5-4-3-crypto@3` for the behaviors
below.

- NEO retains PIN Once authorization across repeat SELECT PIV and a PIV →
  OTP → PIV round trip. Reinsertion and image restore start a fresh session.
- GENERAL AUTHENTICATE with a peer public point in tag `85` returns the
  P-256 shared secret on all three models and P-384 on 4.2.8 and 5.4.3.
- P-256 import uses the existing management authentication. The two legacy
  images also support generation and certificate writes, reads and clears.
  NEO uses four primary slots. YubiKey 4 includes retired slots. The SDK's
  RSA-generation guard for YubiKey 4.2.8 still applies. Native key delete
  returns `6D00` on all three profiles.
  [Yubico key import reference](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/import-asym.html)

  The legacy certificate comparison uses authenticated PIV PUT DATA. The
  adapter can store a public-key template in the certificate object on these
  profiles. Its higher-level certificate install path still requires independent
  public-key evidence before replacing that template.
- In the qualified P-256 profiles, a request with tag `81` and omitted
  `82`, or with an empty `81`, returns `9000`. An empty `7C` returns
  `6A80`. NEO also accepts a 33-byte digest. The traces qualify these
  status words. The model emits an ordinary DER signature, treating an empty
  digest as zero and taking the first 32 bytes of the 33-byte NEO digest.
- For successful RSA-2048 operations, 4.2.8 and 5.4.3 cycle through
  first-fragment sizes from the traces. The cycle starts on each connection
  and covers one and two GET RESPONSE commands. It provides reproducible
  coverage of observed fragment patterns. NEO retains fixed fragmentation.
  The client reconstructs the same complete signature in every case.

### Hardware-qualified YubiKey profiles

The USB CCID comparisons on 15 December 2026 used the same catalog CHUID and
certificate on both physical cards and their paired emulators. Both cards
returned the PIN counter on empty VERIFY immediately after a successful PIN
verification or change. The `@2` profiles return the same counter, so the
SDK reports `Verified=false`. The empty probe does not establish signing
authorization. PUK counters remain unknown to the SDK on both models.

Both cards returned `63C2 → 63C1 → 6983` on successive attempts with
well-formed wrong PIN or PUK values during PIN verification, PIN change, PUK
change, and PIN unblock. NEO also accepted a valid PUK change and a PIN
unblock with the new PUK.

Both cards returned `6D00` on PIV GET SERIAL and OCC GET METADATA. For the
serial, the adapter selects OTP, reads a four-byte number, and reselects PIV.
The profile uses the instance's synthetic serial and a synthetic OTP status
with the observed response length and firmware prefix. The PIV SELECT response
includes the two AID components observed in the physical FCI. See the
[Yubico OTP status format](https://docs.yubico.com/yesdk/users-manual/application-otp/otp-commands.html).

For the 501-byte certificate object, the measured payload lengths and status
words were:

| Model | Initial `Le=00` | Initial `Le=10` (16 bytes) |
| --- | --- | --- |
| NEO | 253 / `61F8` → 248 / `9000` | 253 / `61F8` → 248 / `9000` |
| YubiKey 4 | 254 / `61F7` → 247 / `9000` | 16 / `61FF` → 255 / `61E6` → 230 / `9000` |

### YubiKey 4 credential refusals

The YubiKey 4 profiles exercise the adapter's qualified refusal path
on the basic channel. A credential mutation with the wrong current PIN or PUK
and three attempts remaining returns `63C2`. The adapter checks the direct
`04 02 08` version response in the same transaction and can report `piv.Refused`. The
target credential remains unchanged, and the presented credential loses an
attempt. Inspect retry counters before making another attempt. The passive
PUK probe reports unknown even though a simulator instance tracks the PUK
counter internally. See the [hardware qualification](releases/v0.9.0.md#qualification).

Both YubiKey 4 profiles exercise the qualified `ReadDeviceInfo` round trip
through the Management applet. In `@2`, READ CONFIG carries the same synthetic
serial as OTP and the one-byte `3F` USB masks observed on the physical card.
The firmware version comes from the Management SELECT banner and the PIV
applet version comes from PIV GET VERSION. The sample contains no form-factor
or FIPS masks. Reselecting PIV clears the session's authorization. See the
[device information qualification](architecture.md#device-information-qualification).

### Modeled APDUs

| Exchange | Fusion and split SafeNet | `neo-public@2` | `yubikey4-public@2` |
| --- | --- | --- | --- |
| SELECT (`A4`) | PIV; admin on channel 1; vendor selection on channel 2 | PIV and OTP | PIV, OTP and Management |
| GET DATA (`CB`) | Bound public objects and mirrors, CHUID, label and admin metadata | Bound public objects and CHUID | Bound public objects and CHUID |
| Vendor identity | SafeNet serial (`82 CA 01 04`) | PIV version (`FD`); OTP serial fallback (`00 01 10 00`) | PIV version (`FD`), OTP serial fallback, and Management READ CONFIG (`1D`) |
| Metadata | SafeNet admin selectors `FF8180`, `FF8181`, and `FF840B` | PIV and OCC metadata (`F7`) report unsupported | PIV and OCC metadata (`F7`) report unsupported |
| VERIFY (`20`) | Card PIN and passive counter | Card PIN and passive counter; passive PUK reports unavailable | Card PIN and passive counter; passive PUK gives `6A80` |
| CHANGE REFERENCE (`24`) | PIN and PUK | PIN and PUK | PIN and PUK |
| RESET RETRY COUNTER (`2C`) | PIN unblock with test PUK | PIN unblock with test PUK | PIN unblock with test PUK |
| GENERATE ASYMMETRIC KEY PAIR (`47`) | Fusion generates RSA-2048, P-256, and P-384 keys in the four primary slots. RSA-1024 returns `6A80` after management authentication | | |
| GENERAL AUTHENTICATE (`87`) | AES-128 management-key challenge and response. Fusion also supports RSA and ECDSA signing with generated and imported keys after PIN verification | | |
| PUT DATA (`DB`) | Authorized writes and clears for modeled public cells, including chained commands. Fusion also supports P-256 parameter setup, component-wise key import, independent `7F48` private and `7F49` public clears and an AES-128 management key update at `FF840B` | | |
| GET RESPONSE (`C0`) | Follows pending responses on channel 0 | Follows pending responses on channel 0 | Follows pending responses on channel 0 |

Use `piv sim restore` to restore a virtual card's initial objects and
credentials. PIV RESET (`FB`) and the YubiKey adapter's all-`FF` blocking
presentations require a physical card. See [Work with a virtual card](CLI.md#work-with-a-virtual-card).

The built-in profiles record the source of each modeled behavior. Status and
counter details outside the documented device observations are assumptions for
the named profile. This includes paired retired certificate views on Fusion.

Fusion accepts an authorized empty CCC clear at `5FC107` with `9000`.
Reading the empty CCC returns `6A80` on both Fusion and the split profile.
Fusion also reports `6A82`
for the nine two-byte selectors in `piv.KnownObjects()`, so
`diag object list` shows them as absent. An unrecognized selector still
returns a simulator error. See the [Fusion reset traces](safenet-fusion.md#simulator-reset-behavior).

In the public images, VERIFY with a valid PIN and successful CHANGE PIN
establish session authorization. A rejected PIN presentation clears it on
`63Cx` or `6983`. Empty VERIFY leaves authorization and retry counts
intact. A successful RESET RETRY preserves the previous authorization,
and a rejected RESET RETRY clears it when the command spends a PUK attempt.
A `6A80` format rejection preserves authorization and retry counts.
A data-carrying VERIFY rejected with `6700` clears authorization without
spending an attempt.

In the signing images, successful CHANGE PIN and RESET RETRY clear
the `Once` authorization. A rejected VERIFY with PIN data also clears it.
Empty VERIFY leaves `Once` authorization intact and consumes the `Always`
authorization for the next command.

Chained PUT DATA accepts both the standard final APDU with no `Le` and the
form emitted by the PIV client with `Le`. [NIST SP 800-73-5 Part 2, §§3.2–3.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf#page=23).

Supported exchanges model specific observed or synthetic scenarios. Missing
coverage produces a simulator error rather than a generic device response.
Use the strict `emulator/replay` transport for exact, ordered APDU regression
fixtures and call `Verify` to catch an unfinished exchange or a mismatch even
if the application handled its original error. Interactive simulation is
useful when testing separate initial states, retries, and connection faults.

`sim.FaultReplyStatus` returns the supplied `Fault.SW` as a card reply once
a modeled handler and validation complete. It discards the handler's changes
and response data. Use terminal ISO 7816 warnings or errors (`62xx`–`6Fxx`,
excluding `6Cxx`). Target `CommandPutDataFinal` for a chained write. Chain
acknowledgments, GET RESPONSE, and length corrections follow the usual framing
rules. Only validated application replies count toward the fault occurrence.
Check `Device.Problems()` for unmodeled commands and unused faults.
Events include the four wire header bytes when available and a typed reason
for `ErrUnmodeled` exchanges, without command data or underlying error text.

Hardware attestation, Secure Messaging, and virtual system PC/SC readers
are outside this release's scope.
