# YubiKey 5.7.4 operator guide

This checker collects the [#117 hardware checklist](https://github.com/PeculiarVentures/piv-go/issues/117) on a dedicated non-FIPS YubiKey 5C NFC over USB. Use the [qualification checkout and prerequisites](hardware-qualification.md#get-started). Close other smart-card clients and turn off raw tracing.

## Run the normal checks

Use a local interactive terminal and a **disposable test key**. Prepare the current management key in hex and PIV PIN. Both retry counters must be full. The default test slots are `9A` and `95`. The checker requires absent key metadata, certificate and standalone public object in both slots. It uses CHUID only when initially absent. It verifies identity on each connection.

```sh
./scripts/qualify.sh yubikey --interactive --out "$HOME/yk574-check"
```

1. Choose the PC/SC reader and compare the local serial with the intended device. Type the serial to authorize test writes. Enter credentials through the hidden prompts.
2. Leave the device connected. During S5 follow **each** touch or no-touch instruction. An intentionally missed touch takes time. Expiry controls wait 16 seconds. Allow several minutes.
3. Check `summary.md` and `manifest.json` in the new directory. Share only the reviewed `evidence.zip` privately. Include any skipped stages and the reason. Never send the credentials, terminal transcript or reader details.

This command runs S0–S5. It generates, imports and removes temporary keys, writes a disposable certificate and probes an empty CHUID. It leaves MOVE and PIV reset for separate runs. A PC/SC session reset during ordinary checks clears session state without erasing PIV.

For an inventory without credential entry or writes, add `--stage S0`. To repeat a single stage, use `--stage S1` through `--stage S5` and a new output directory. To use other empty slots specify, for example, `--primary 9D --retired 94`. For [#98](https://github.com/PeculiarVentures/piv-go/issues/98) on a matching **5.7.3** device, add `--firmware 5.7.3` and keep results separate. The checker rejects firmware mismatches, including Preview devices.

## Separate opt-in runs

Review the preceding evidence before each run. MOVE uses only disposable keys and the invalid reference `00`. It checks ownership, metadata and both public-object locations before and after each move and across reconnects.

```sh
./scripts/qualify.sh yubikey --interactive --stage MOVE --out "$HOME/yk574-move"
```

**S6 erases the entire PIV application and resets its credentials.** It changes retry limits and intentionally blocks both PIN and PUK as part of the SDK reset procedure. Use only a dedicated card with factory credentials, empty user slots and no PIV data that must be retained. The checker requires separate confirmation at the terminal. An interruption can leave the credentials changed or blocked.

```sh
./scripts/qualify.sh yubikey --interactive --stage S6 --confirm-reset --out "$HOME/yk574-reset"
```

## Coverage

| Stage | Measurements |
| --- | --- |
| S0 | PIV, OTP and Management identity, form factor, FIPS information, management algorithm, retry counts and slot state. Standalone S0 and S6 inspect all 24 user slots. Other runs inspect the selected pair. |
| S1 | 21 object selectors before and after VERIFY, short and full PIV and OTP SELECT with and without Le on fresh sessions, and the CLI object list with a seeded certificate |
| S2 | Generated and imported P-256, P-384, RSA-1024/2048/3072/4096, Ed25519 and X25519 in both slots. Reopened key identity and origin, signature checks, agreement with a host peer, template variants, authorization order, bad inputs and refusals |
| S3 | PIN Once, PIN Always, protected reads and management-authorized writes across repeated or failed SELECT, applet changes, reconnect and PC/SC reset |
| S4 | Attestation CA and F9 metadata, generated-key signature verification and empty/imported slot refusals |
| S5 | P-256 and RSA-2048 signatures and X25519 agreement with Always and Cached touch, both PIN policies, timeout, retry, cache boundaries and cross-slot behavior |
| MOVE | Empty and occupied destinations, invalid references and reopened state |
| S6 | SET PIN RETRIES with each authorization missing, successful change, immediate repeat, reopened credentials, PIV reset prerequisites, factory state, empty slots and a fresh attestation verified with the original CA |

The checker never rotates the management key. Coordinate any separate management-touch measurements with [#116](https://github.com/PeculiarVentures/piv-go/issues/116).

## Rehearse and compare

Omit both `--interactive` and `--reader` to use a new in-memory simulator. The simulator uses a virtual clock and supplies the requested touches. MOVE and SET PIN RETRIES can report missing model support. The reset case can still run on the disposable simulator.

```sh
./scripts/qualify.sh yubikey --stage ALL --out "$HOME/yk574-sim"
./scripts/qualify.sh yubikey --stage MOVE --out "$HOME/yk574-move-sim"
./scripts/qualify.sh yubikey --stage S6 --confirm-reset --out "$HOME/yk574-reset-sim"
```

Review the [common report format](hardware-qualification.md#share-evidence). If the checker stops, a key or object may remain. Use read-only S0 and review the last recorded state before taking any further action. Credential errors stop the run. Do not guess or retry credentials.
