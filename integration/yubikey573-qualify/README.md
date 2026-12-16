# YubiKey 5.7.4 PIV qualification

Run this tool on the computer with the physical YubiKey to capture traces for
comparison with the PIV emulator. YubiKey Manager gates extended PIV algorithms
and native deletion at 5.7.0. The PIV Technical Manual lists those commands for
5.7.4. [YubiKey Manager 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py) · [Yubico PIV Technical Manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html#advanced-key-management-functions)

The extended crypto test targets an ordinary non-FIPS YubiKey 5C NFC with
PIV version 5.7.4. The read-only and generation/deletion modes also accept
devices reporting PIV 5.7.0 or later.

```sh
git clone --branch codex/tmp-yubikey573-qualification --single-branch \
  https://github.com/PeculiarVentures/piv-go.git
cd piv-go
```

## Prerequisites

- Run on macOS or Linux from the repository root using the Go version in
  `go.mod`, with cgo, USB CCID, and PC/SC support. On Linux, install the
  PC/SC development headers and `pkg-config`.
- Connect an ordinary non-FIPS YubiKey 5C NFC with a PIV applet reporting
  `5.7.0` or later, including `5.7.4` and later minor versions.
- For either key test, use a dedicated test card, its current PIV management
  key, and an unused retired slot from `82` through `95`. The crypto test
  also needs the current PIV PIN. Slot numbers in the examples are hexadecimal.

## Capture a read-only trace

List reader names, then copy the exact name of the target reader. The list
appears only in your terminal.

```sh
go run ./integration/yubikey573-qualify/main.go --list-readers
```

Set `READER` to the selected name. Use a fresh output path for each run.

```sh
READER='exact PC/SC reader name'
TRACE_DIR=$(mktemp -d)
go run ./integration/yubikey573-qualify/main.go \
  --reader "$READER" --out "$TRACE_DIR/yubikey573-read.jsonl"
```

This mode reads the PIV and OTP versions, native PIN, PUK and management
metadata, the PIV serial response shape, and the Management configuration.
Add `--slot 95` to include a native metadata read for a retired slot. The tool
reselects PIV after inspecting OTP and Management. Keep the trace even if a
command returns an unexpected status.

## Capture generation and native deletion

Choose an unused retired slot. The tool checks the PIV version against the
minimum and verifies that the reported versions agree across applets. It
checks that the slot has no native key, certificate, or standalone public key
before generating anything. Run this mode in an interactive terminal and enter the
current management key in hex at the hidden prompt. Press Enter with no input
to cancel at the prompt.

```sh
go run ./integration/yubikey573-qualify/main.go \
  --reader "$READER" --out "$TRACE_DIR/yubikey573-keys.jsonl" \
  --write-test --slot 95
```

The write test exercises RSA-3072, RSA-4096, Ed25519, and X25519. It compares
the returned public key with native slot metadata, sends the native delete
command for the key it generated, then checks that the slot is empty before
proceeding. The only planned persistent operations are generation and deletion
in the selected slot. [Yubico key deletion](https://docs.yubico.com/software/yubikey/tools/pivtool/piv-tool-command.html#delete-key)

If the tool reports that a temporary key may remain, or the write run is
interrupted before the final outcome, keep the trace and inspect that slot
on the same test key. Confirm the slot state and ownership of its contents
before any manual cleanup or another write run.

A `completed_with_unsupported` outcome exits successfully. It means the card
returned a direct unsupported status for at least one algorithm and the tool
confirmed that the slot was empty afterward. A `failed` outcome exits
with an error and preserves the partial trace. An unverified generation or
cleanup stops the run before it reaches later algorithms.

## Capture signatures, X25519 agreement, and import on 5.7.4

Use a fresh output path and the same exact reader name. Run interactively
and enter the current management key in hex and the current PIV PIN at the
hidden prompts.

```sh
go run ./integration/yubikey573-qualify/main.go \
  --reader "$READER" --out "$TRACE_DIR/yubikey574-crypto.jsonl" \
  --crypto-test --slot 95
```

The tool first checks device identity and verifies that the retired slot
has no key, certificate, or standalone public-key object. It submits one
PIN verification before creating test keys. A wrong PIN can consume one
attempt and stops the run before any key write.

| Test keys | Checks |
| --- | --- |
| Card-generated RSA-3072 and RSA-4096 | SHA-256 signatures using PKCS#1 v1.5 and PSS with a 32-byte salt |
| Card-generated Ed25519 | Pure signatures on an empty message and a short synthetic message |
| Card-generated X25519 | Shared secret compared with an independent host calculation |
| Host-generated P-256, Ed25519, X25519, RSA-3072, and RSA-4096, imported one at a time | Public key and imported origin checked against native metadata. Repeat the matching operation above, or verify a P-256 ECDSA SHA-256 signature |

The script generates fresh synthetic import keys in memory. It uses the
retired slot's default policies for generation and PIN Once with touch Never
for import. It verifies each signature off-card using Go's cryptographic
implementation. [Yubico key metadata](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html)

The script checks ownership before native deletion and verifies the empty
slot before starting the next case. An unsuccessful signature or agreement
is recorded, then the remaining cases run if the slot is safely cleaned up.
An uncertain key write, identity mismatch, or unverified cleanup stops the
run. Key writes and deletes are confined to the selected retired slot. If
the trace says a temporary key may remain, inspect the slot before retrying.

## Share the results

Send the generated JSONL, including an incomplete file from a failed run.
Each APDU record contains its stage, header, Lc, Le when present, frame
lengths, and status word. This includes chained import fragments and each
GET RESPONSE. Crypto records add the algorithm, key origin, input/output
lengths, and verification result. Reader names, serial numbers, credentials,
challenge-response data, certificates, key bytes, signatures, and shared
secrets stay out of the trace. Version observations record the values returned
by PIV, OTP, and Management. The final `outcome` record includes the PIV applet `version` when
available, including on later failures, and reports whether a temporary key
may remain in the selected slot.

## Run the offline checks

Run the script's simulated-card tests without connecting a test device.

```sh
go test ./integration/yubikey573-qualify/main.go ./integration/yubikey573-qualify/main_test.go
```
