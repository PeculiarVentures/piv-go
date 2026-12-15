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
| `neo-public@1` | PIV and OTP selection, version, serial fallback, slots, CHUID and passive PIN/PUK status | PIN verification and changes |
| `yubikey4-public@1` | Ordinary YubiKey 4, device firmware and PIV applet `4.2.8`; PIV and Management selection, synthetic identity data, slots, CHUID, and passive PIN status | PIN verification, PIN and PUK changes, and PIN unblock with the PUK |

### YubiKey 4 credential refusals

The `yubikey4-4-2-8@1` profile exercises the adapter's qualified refusal path
on the basic channel. A credential mutation with the wrong current PIN or PUK
and three attempts remaining returns `63C2`. The adapter checks the direct
`04 02 08` version response in the same transaction and can report `piv.Refused`. The
target credential remains unchanged, and the presented credential loses an
attempt. Inspect retry counters before making another attempt. The passive
PUK probe reports unknown even though a simulator instance tracks the PUK
counter internally. See the [hardware qualification](releases/v0.9.0.md#qualification).

A hardware credential check on 11 December 2026 recorded `63C2`, `63C1`,
then `6983` on successive wrong attempts for VERIFY PIN and CHANGE PUK. The
profile also uses `6983` on exhaustion in the other modeled credential paths
as a simulation assumption.

The same profile exercises the qualified `ReadDeviceInfo` round trip through
the Management applet. The single modeled READ CONFIG page carries a synthetic
serial and USB masks. The version is available from the Management SELECT
banner, and the PIV applet version comes from PIV GET VERSION. The sample
contains no form-factor or FIPS masks. Reselecting PIV clears the session's
authorization. See the [device information qualification](architecture.md#device-information-qualification).

### Modeled APDUs

| Exchange | Fusion and split SafeNet | NEO | YubiKey 4.2.8 |
| --- | --- | --- | --- |
| SELECT (`A4`) | PIV; admin on channel 1; vendor selection on channel 2 | PIV and OTP | PIV and Management |
| GET DATA (`CB`) | Bound public objects and mirrors, CHUID, label and admin metadata | Bound public objects and CHUID | Bound public objects and CHUID |
| Vendor identity | SafeNet serial (`82 CA 01 04`) | PIV version (`FD`); OTP serial fallback (`00 01 10 00`) | PIV version (`FD`), synthetic PIV serial (`F8`), and Management READ CONFIG (`1D`) |
| Metadata | SafeNet admin selectors `FF8180`, `FF8181`, and `FF840B` | PIV metadata (`F7`) reports unsupported | PIV metadata (`F7`) reports unsupported |
| VERIFY (`20`) | Card PIN and passive counter | Card PIN and passive counter; passive PUK reports unavailable | Card PIN and passive counter; passive PUK gives `6A80` |
| CHANGE REFERENCE (`24`) | PIN and PUK | PIN | PIN and PUK |
| RESET RETRY COUNTER (`2C`) | PIN unblock with test PUK | | PIN unblock with test PUK |
| GENERAL AUTHENTICATE (`87`) | AES-128 management-key challenge and response | | |
| PUT DATA (`DB`) | Authorized writes and clears for modeled public cells, including chained commands | | |
| GET RESPONSE (`C0`) | Follows pending responses on channel 0 | Follows pending responses on channel 0 | Follows pending responses on channel 0 |

The built-in profiles record the source of each modeled behavior. Status and
counter details outside the documented device observations are assumptions for
the named profile. This includes paired retired certificate views on Fusion.

The Fusion profile reports the observed `6A80` for an empty CCC at `5FC107`.
The split profile models the same response. Other selectors require explicit
profile coverage, so an unrecognized selector in the standard PIV tag range
still returns a simulator error. [Fusion observation](safenet-fusion.md#empty-public-objects-during-reset).

The PIN session follows the status of the command. A successful VERIFY or
CHANGE PIN establishes authorization, and `63Cx` clears it. A successful
RESET RETRY preserves the previous authorization, and `63Cx` clears it while
spending a PUK attempt. A `6A80` format rejection preserves both authorization
and retry counts. The modeled profiles assume that a data-carrying VERIFY
rejected with `6700` clears authorization without spending an attempt.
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
