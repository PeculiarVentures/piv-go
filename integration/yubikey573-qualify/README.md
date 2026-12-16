# Qualify YubiKeys with PIV applet version 5.7.0 or later

Run this tool on the computer with the physical YubiKey. The trace is intended
to compare the device with the V1.2 emulator profile for 5.7.3 or serve as
qualification evidence for the exact recorded version. YubiKey Manager gates
extended PIV algorithms and native deletion at 5.7.0, while the corresponding
Technical Manual command sections list 5.7.4. [YubiKey Manager 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py) · [Yubico PIV Technical Manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html#advanced-key-management-functions)

## Prerequisites

- Run on macOS or Linux from the repository root using the Go version in
  `go.mod`, with cgo, USB CCID, and PC/SC support. On Linux, install the
  PC/SC development headers and `pkg-config`.
- Connect an ordinary non-FIPS YubiKey 5C NFC with a PIV applet reporting
  `5.7.0` or later, including `5.7.4` and later minor versions.
- For generation and deletion, use a dedicated test card, its current PIV
  management key, and an unused retired slot from `82` through `95`. Slot
  numbers in the examples are hexadecimal.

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

## Share the results

Send the generated JSONL files from both modes, including incomplete files
from failed runs. The files contain APDU headers, response status words,
lengths, and selected metadata fields. Reader names, serial numbers,
credentials, challenge-response data, certificates, and key bytes stay out
of the trace. Version observations record the values returned by PIV, OTP, and
Management. The final `outcome` record includes the PIV applet `version` when
available, including on later failures, and reports whether a temporary key
may remain in the selected slot.

## Run the offline checks

Run the script's simulated-card tests without connecting a test device.

```sh
go test ./integration/yubikey573-qualify/main.go ./integration/yubikey573-qualify/main_test.go
```
