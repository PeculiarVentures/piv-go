# SafeNet Fusion card check

Use this temporary branch to compare a SafeNet eToken Fusion PIV card with the
`fusion-public@1` simulator. The first handoff covers **S0 through S3 only**.
Run one stage at a time and review its result before continuing. S0 alone is
useful if you have no dedicated test card or cannot confirm the credentials.

**Use a dedicated test card for writes.** An incorrect management key (MGM)
or PIN can consume a retry. Treat a lockout as potentially permanent.
The checker never needs the PUK. Keep GoodKey, PKCS#11 clients and any raw
smart-card tracing tools closed. Leave the card in the same reader.

## Prepare the checkout

Run the examples from the repository root in a POSIX shell. If you received
`fusion-check.bundle` instead of a remote branch, place it outside the
working tree, then fetch it from an up-to-date clone of piv-go first.

```sh
git fetch /path/to/fusion-check.bundle refs/heads/test/fusion-hardware-qualification:refs/heads/test/fusion-hardware-qualification
```

Use Go 1.25 or later and a working PC/SC development environment. Linux
builds need a C compiler, `pkg-config` and `libpcsclite-dev`. Enable cgo on Linux and macOS
for the hardware backend. Windows uses the Smart Card service and the
reader driver. Use a private output directory outside the checkout.

```sh
git switch test/fusion-hardware-qualification
git rev-parse HEAD
go version
umask 077
work=$(mktemp -d)
printf 'Results directory: %s\n' "$work"
go run ./cmd/fusion-check --help
```

On Windows, use a native interactive terminal for the hidden prompts.
In PowerShell, set `$work = (New-Item -Type Directory -Path (Join-Path $env:TEMP (New-Guid))).FullName`,
use `$reader = Read-Host 'Exact PC/SC reader name'` and
`$serial = Read-Host 'Hex serial from S0'` at the corresponding steps,
and join each multi-line command into one line, removing the backslash.

## Rehearse without a reader

Omitting `--reader` selects a fresh in-memory simulator. These commands do
not use a physical card or ask for your credentials. Give each invocation
a new output directory.

```sh
go run ./cmd/fusion-check --stage S0 --out "$work/sim-S0"
go run ./cmd/fusion-check --stage S1 --out "$work/sim-S1"
go run ./cmd/fusion-check --stage S2 --out "$work/sim-S2"
go run ./cmd/fusion-check --stage S3 --out "$work/sim-S3"
```

## S0 · Inspect the physical card

Find the exact PC/SC reader name. Copy it locally, including any spaces
and the reader index. Keep the terminal output private.

```sh
go run ./cmd/fusion-check --list-readers
```

```sh
printf 'Exact PC/SC reader name: '
read -r reader
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --stage S0 --out "$work/card-S0"
cat "$work/card-S0/summary.md"
```

S0 reads the card identity, admin version, PIN and MGM retry metadata and
all 24 key slots. It does not present credentials. Review `summary.md`.
Copy the hexadecimal
serial printed by S0 exactly as displayed. Do not convert the printed
number on the card or include the serial in the results you share.

```sh
printf 'Hex serial from S0: '
read -r serial
```

Before continuing, confirm all of the following.

- The reader and card match the test device. The admin applet is v4.00.
- Both retry counters are readable and full. You know the current PIN and
  16-byte AES-128 MGM for this card. Do not guess or try factory values.
- For S2 with certificates, the reported label class must be `Fusion NFC PIV`.
  Skip the certificate checks if the storage layout cannot be confirmed.
- The chosen slot has empty container metadata and both public objects
  are empty. Skip any stage that needs an occupied or uncertain slot.
- You accept that a failure may leave a test key or certificate in the slot.
  The checker stops before attempting further changes after an error.

## First hardware run

The `-buildvcs=true` Go option records the checkout revision in the manifest.
Each physical write command requires the exact reader, the expected serial,
an explicit slot list and `--allow-write`. Enter the MGM as 32 hexadecimal
digits and the PIN only at the hidden terminal prompts. Do not pass secrets
as command arguments or redirect a transcript to the report directory.

### S1 · Import in 9D

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S1 --slots 9D --out "$work/card-S1"
```

The checker compares the imported P-256 public key after reconnecting,
verifies a signature locally, deletes the key and confirms the final empty
state. This is the closest match to the earlier vendor import captures.
Stop here for the smallest write test.

### S2 · Retired slot 83

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S2 --slots 83 --out "$work/card-S2"
```

This case exercises RSA-3072 and the special mirror at `FFF327`. It installs
a test certificate, previews the identical certificate, renews it, removes
the certificate and checks that the original key still signs before deletion.
Compare the standard object and mirror after each change.

For a key-only check, add `--skip-certificates` to the S2 command before
running it. Run only one variant. The shorter case uses two MGM
authentications and leaves the certificate checks unmeasured.

### S3 · Generate in 9C

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S3 --slots 9C --out "$work/card-S3"
```

This case generates P-256, verifies the public key and a signature, and
clears only 9C with `ResetSlot`. It never calls `ResetToken`.

**Stop after S3 and return the results.** There is no need to repeat a
successful stage for a second trace.

## Optional coverage after review

All active stages use fresh test keys. Counts below assume a complete
successful run without filters. An MGM authentication is one challenge and
response exchange. The counts describe expected use of the correct key.
Never retry a rejected authentication.

| Stage | Operation and scope | Cases | MGM authentications |
| --- | --- | ---: | ---: |
| S0 | Inventory, 24 slots | 1 | 0 |
| S1 | Import P-256 in 9D | 1 | 2 |
| S2 | Import RSA-3072 in 83 and exercise certificates | 1 | 5 |
| S3 | Generate P-256 in 9C | 1 | 2 |
| S4 | Import P-384, RSA-2048 and RSA-3072 in 9D | 3 | 6 |
| S5 | Import P-256 in 9A, 9C, 9E, 82, 84 and 95 | 6 | 12 |
| S6 | Remaining imports across the 24 slots | 85 | 170 |
| S7 | Remaining generation cases in 9A, 9C, 9D and 9E | 15 | 30 |

S6 excludes the fixed cases assigned to S1, S2, S4 and S5. S7 excludes S3.
The partition is fixed even if you skipped an earlier stage. Together these
cover 96 import pairs and 16 generation pairs. Generation includes legacy
RSA-1024 only for compatibility testing. Skip it if local policy excludes it.

For an additional physical check, select just the requested stage, slots and
algorithm. Confirm that each slot is empty before proceeding. The first
example runs all three S4 cases. The second selects two S5 slots. The
last two examples each select a single case. Run them separately only
if requested.

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S4 --slots 9D --out "$work/card-S4"
```

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S5 --slots 82,95 --out "$work/card-S5-82-95"
```

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S6 --slots 95 --alg p384 --out "$work/card-S6-95-p384"
```

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --allow-write --stage S7 --slots 9A --alg rsa2048 --out "$work/card-S7-9A-rsa2048"
```

## If anything fails

Stop the run. Do not retry a PIN or MGM, change credentials, initialize the
card, reset the token or attempt cleanup. Preserve the partial output and
report the last stage, slot and operation. A missing response may mean the
card already accepted a change. A card may also accept import and reject
signing for that slot. In either case a test key can remain on the card.
A fresh S0 inspection with a new output directory is the only follow-up
to run before review.

The checker reserves a local stop file under `fusion-check/stops` in the
user configuration directory before an active hardware run. It releases the
reservation on clean completion. If the process exits unexpectedly or the
check fails, keep the marker in place. It prevents another active run for
that serial under the same user profile. Do not switch computers or user
profiles to bypass it.

## What to send back

| File | What to review |
| --- | --- |
| `summary.md` | Check the stage outcome, MGM count and any possible test material left on the card. |
| `manifest.json` | Confirm the backend, build details and coverage. |
| `matrix.csv` | Check the result of each operation for each selected pair. |
| `events.jsonl` | Match a case ID to slot snapshots and the ordered, filtered APDU trace. |

In the APDU records, `le=-1` means the field was absent. For short commands,
`le=256` represents the encoding `00`. Look for `extended=true` on the
RSA-3072 signing command. The frame response length includes
the two status bytes. Credential events contain only the operation and
outcome plus ordering information. No key component values are needed.

Share the checker-created result directories with the maintainer through
the agreed private channel. Include the commit, OS, Go version, connection
type and any skipped stages with reasons. Keep the serial, reader-specific
identifiers, terminal history, raw APDUs and all credentials private.

Compare matching cases on the simulator and card using the operation, slot,
algorithm, object selectors, chaining, status words and resulting state.
A direct `6A82` on a mapped public object can mean that object is empty.
A failed GET RESPONSE cannot establish absence. A host refusal before the
target command leaves the card capability unmeasured. Keep skipped and
unverified cases separate from confirmed card responses.

See [SafeNet Fusion behavior and earlier hardware evidence](safenet-fusion.md).
