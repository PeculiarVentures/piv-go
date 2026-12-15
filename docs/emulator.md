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
`sim.Open` restores a previously created ID without consulting the catalog.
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
| `fusion-public@1` | PIV and SafeNet channels; label, serial, slots, CHUID and credential metadata; shared certificate and CHUID views | PIN and PUK changes, PIN unblock, AES-128 management authentication, writes to modeled public objects |
| `split-public@1`, `split-mirror-only@1` | Synthetic SafeNet profile with independent standard and mirror views, including a mirror-only image | Same command family as Fusion, with independent cells |
| `neo-public@2` | YubiKey NEO firmware `3.4.9`, PIV applet `1.0.4`. PIV and OTP selection, serial fallback, slots, CHUID and passive PIN/PUK status | PIN verification, PIN and PUK changes, and PIN unblock with the PUK |
| `yubikey4-public@2` | Ordinary YubiKey 4, firmware and PIV applet `4.2.8`. PIV, OTP and Management selection, serial fallback, slots, CHUID, and passive PIN/PUK status | PIN verification, PIN and PUK changes, and PIN unblock with the PUK |

Use the `@2` images for new comparisons with these physical models. The
original `@1` images and saved instances retain their original APDU behavior.
To switch an existing lab to the new profile, create another instance from
the `@2` image with a new ID. Open these snapshots with a build that supports
`@2`. An older build may report a valid `@2` snapshot as corrupt.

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

| Exchange | Fusion and split SafeNet | NEO `@2` | YubiKey 4.2.8 `@2` |
| --- | --- | --- | --- |
| SELECT (`A4`) | PIV; admin on channel 1; vendor selection on channel 2 | PIV and OTP | PIV, OTP and Management |
| GET DATA (`CB`) | Bound public objects and mirrors, CHUID, label and admin metadata | Bound public objects and CHUID | Bound public objects and CHUID |
| Vendor identity | SafeNet serial (`82 CA 01 04`) | PIV version (`FD`); OTP serial fallback (`00 01 10 00`) | PIV version (`FD`), OTP serial fallback, and Management READ CONFIG (`1D`) |
| Metadata | SafeNet admin selectors `FF8180`, `FF8181`, and `FF840B` | PIV and OCC metadata (`F7`) report unsupported | PIV and OCC metadata (`F7`) report unsupported |
| VERIFY (`20`) | Card PIN and passive counter | Card PIN and passive counter; passive PUK reports unavailable | Card PIN and passive counter; passive PUK gives `6A80` |
| CHANGE REFERENCE (`24`) | PIN and PUK | PIN and PUK | PIN and PUK |
| RESET RETRY COUNTER (`2C`) | PIN unblock with test PUK | PIN unblock with test PUK | PIN unblock with test PUK |
| GENERAL AUTHENTICATE (`87`) | AES-128 management-key challenge and response | | |
| PUT DATA (`DB`) | Authorized writes and clears for modeled public cells, including chained commands | | |
| GET RESPONSE (`C0`) | Follows pending responses on channel 0 | Follows pending responses on channel 0 | Follows pending responses on channel 0 |

Use `piv sim restore` to restore a virtual card's initial objects and
credentials. PIV RESET (`FB`) and the YubiKey adapter's all-`FF` blocking
presentations require a physical card. See [Work with a virtual card](CLI.md#work-with-a-virtual-card).

The built-in profiles record the source of each modeled behavior. Status and
counter details outside the documented device observations are assumptions for
the named profile. This includes paired retired certificate views on Fusion.

The Fusion profile reports the observed `6A80` for an empty CCC at `5FC107`.
The split profile models the same response. Other selectors require explicit
profile coverage, so an unrecognized selector in the standard PIV tag range
still returns a simulator error. [Fusion observation](safenet-fusion.md#empty-public-objects-during-reset).

In the simulator, VERIFY with a valid PIN and successful CHANGE PIN
establish authorization. A rejected PIN presentation clears it when the
response is `63Cx` or when it exhausts retries with `6983`. Empty VERIFY
leaves authorization and retry counts intact. A successful RESET RETRY
preserves the previous authorization. A rejected RESET RETRY clears it
when the command spends a PUK attempt. A `6A80` format
rejection preserves both authorization and retry counts. The modeled
profiles assume that a data-carrying VERIFY rejected with `6700` clears
authorization without spending an attempt.
Chained PUT DATA accepts both the standard final APDU with no `Le` and the
form emitted by the PIV client with `Le`. [NIST SP 800-73-5 Part 2, §§3.2–3.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf#page=23).

Supported exchanges model specific observed or synthetic scenarios. Missing
coverage produces a simulator error rather than a generic device response.
Use the strict `emulator/replay` transport for exact, ordered APDU regression
fixtures and call `Verify` to catch an unfinished exchange or a mismatch even
if the application handled its original error. Interactive simulation is
useful when testing separate initial states, retries, and connection faults.

Signing, key import and generation, hardware attestation, Secure Messaging,
and virtual system PC/SC readers are outside this release's scope.
