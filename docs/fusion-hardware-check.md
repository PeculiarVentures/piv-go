# SafeNet Fusion card check

Use this temporary qualification branch to compare a SafeNet eToken Fusion
PIV card with the `safenet-fusion-4.00` simulator from v0.11.0. The first
handoff covers **S0 through S3 only**. Run one stage at a time and review its
result before continuing. S0 alone is useful if you have no dedicated test
card or cannot confirm the credentials.

**Use a dedicated test card for writes.** An incorrect management key (MGM)
or PIN can consume a retry. Treat a lockout as potentially permanent.
The checker never needs the PUK. Keep GoodKey, PKCS#11 clients and any raw
smart-card tracing tools closed. Leave the card in the same reader.

## Prepare the checkout

Run the examples from the repository root in a POSIX shell. Fetch the
temporary checker branch before the first run.

```sh
git fetch origin test/fusion-check-v011
git switch --track origin/test/fusion-check-v011
```

For an existing checkout of this branch, use `git pull --ff-only` to update it.

Use Go 1.25 or later and a working PC/SC development environment. Linux
builds need a C compiler, `pkg-config` and `libpcsclite-dev`. Enable cgo on
Linux and macOS for the hardware backend. Windows uses the Smart Card
service and the reader driver. Use a private output directory outside the
checkout.

```sh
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

Omitting `--reader` selects a fresh in-memory `safenet-fusion-4.00` card
with generated synthetic credentials. Give each invocation a new output
directory.

```sh
go run ./cmd/fusion-check --stage S0 --out "$work/sim-S0"
go run ./cmd/fusion-check --stage S1 --out "$work/sim-S1"
go run ./cmd/fusion-check --stage S2 --out "$work/sim-S2"
go run ./cmd/fusion-check --stage S3 --out "$work/sim-S3"
```

For the full offline matrix, run the remaining stages in the same way.

```sh
for stage in S4 S5 S6 S7; do
  go run ./cmd/fusion-check --stage "$stage" --out "$work/sim-$stage" || break
done
```

To reproduce the eight transport fault checks, run this simulator test.
It drops five replies after commits and rejects three commands before
transmission. Each case checks the last command sent and inspects the
resulting slot on a separate read-only connection. Never simulate a lost
response by unplugging a physical card.

```sh
go test ./cmd/fusion-check -run '^TestLifecycleStopsAtSimulatorFault$' -count=1 -v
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
all 24 key slots without presenting credentials. It repeats the reads
after reconnecting. Review `summary.md` before entering any secrets.

**Continue only after a complete inventory of 24 verified slots.**
Check the metadata, standard object, mirror, SDK comparisons and the
second read. Two identical errors, such as `6982` on both reads, cannot
establish a slot's state. If a check fails, return the partial results
and stop. A successful inventory can include occupied slots and low retry
counts. It does not authorize writes.

On Fusion a direct `6A82` without data can mean an empty public object.
This alone does not prove the slot is empty. Both public views and the
container metadata must agree. A failed GET RESPONSE after `61xx` cannot
establish absence.

Copy the hexadecimal serial printed by S0 exactly as displayed. Do not
convert the printed number on the card or include the serial in the results
you share.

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
an explicit slot list and `--allow-write`.

### Choose how to supply the MGM and PIN

Physical stages S1–S7 accept `--mgm` (the current AES-128 key as 32 hex
digits without separators) and `--pin` (1–8 UTF-8 bytes). Quote the PIN to
preserve leading zeros. The checker prompts privately for each omitted
value. Passing both runs without a terminal. Empty or repeated values are
rejected. Omit both flags for S0, reader listing and simulator runs.

**Use arguments only with disposable test credentials.** Values can appear
in process listings, shell history and script logs. Disable shell tracing
and keep command transcripts out of the results. The checker excludes the
credentials from its reports. Never provide a PUK.

For repeated runs, set `mgm` and `pin` once in your script or read them
locally in Bash or Zsh after reviewing S0.

```sh
set +x
printf 'Current MGM (32 hex digits): '
IFS= read -rs mgm
printf '\nCurrent PIN: '
IFS= read -rs pin
printf '\n'
```

The following commands reuse these values. To use hidden prompts instead,
remove the `--mgm="$mgm" --pin="$pin"` line. To prompt only for the PIN,
keep just `--mgm="$mgm"`. Run each stage once and review its results before
continuing. Clear the variables with `unset mgm pin` when finished.

### S1 · Import in 9D

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --mgm="$mgm" --pin="$pin" \
  --allow-write --stage S1 --slots 9D --out "$work/card-S1"
```

PowerShell equivalent, with `$mgm` and `$pin` set to the current test card
values as strings. Choose one of the two S1 commands.

```powershell
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" --mgm="$mgm" --pin="$pin" --allow-write --stage S1 --slots 9D --out "$work/card-S1"
```

The checker compares the imported P-256 public key after reconnecting,
verifies a signature locally, deletes the key and confirms the final empty
state. This is the closest match to the earlier vendor import captures.
Stop here for the smallest write test.

### S2 · Retired slot 83

```sh
go run -buildvcs=true ./cmd/fusion-check --reader "$reader" --serial "$serial" \
  --mgm="$mgm" --pin="$pin" \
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
  --mgm="$mgm" --pin="$pin" \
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
| S7 | Remaining generation cases in 9A, 9C, 9D and 9E | 11 | 22 |

S6 excludes the fixed cases assigned to S1, S2, S4 and S5. S7 excludes S3.
The partition is fixed even if you skipped an earlier stage. Together these
cover 96 import pairs and 12 generation pairs. Since v0.11.0 the managed SDK
refuses RSA-1024 generation on Fusion. The checker excludes those four
historical cases and rejects `--alg rsa1024` before opening a backend.

The S4–S7 examples use hidden prompts. You can add the same
`--mgm="$mgm" --pin="$pin"` arguments as above.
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

### Local stop marker

A `.stop` file prevents this checker from starting another active run for
the same serial under your user profile. The file does not change card
credentials or retry counters. S0 remains available.

Before asking for credentials, the checker looks for an existing marker.
It creates one immediately before the first sensitive exchange. Cancelling
either prompt with Ctrl-C records `INTERRUPTED`. Neither cancellation nor
a failure of the initial read-only checks creates a marker. The local
configuration directory must support hard links and, on macOS and Linux,
directory synchronization. If reservation fails, the checker stops before
presenting credentials to the card.

A rejected credential can consume a retry even if no key was
written. After a rejection, lost response or uncertain write, leave the
marker in place. Do not switch user profiles or computers to retry.

### Reviewing a stale marker

An earlier build (`651faab`) could leave a marker even before it contacted
the card. To review a blocked run, use the marker path shown locally by the
checker. The file lives under `fusion-check/stops` in the user configuration
directory. Keep that path private.

1. Confirm that all active checker processes for this card have exited.
   Preserve the original results. Run S0 again with a new output directory.
2. Have the maintainer compare both inventories, including identity, retry
   counters and target slot state, and inspect the failure evidence. An
   incomplete log or a zero count alone cannot prove that nothing was sent.
3. Only if the maintainer confirms the marker is stale, for example after
   cancellation at the old credential prompt, move **that single file**
   to a private archive outside the stops directory. Keep other markers.
   If a credential was rejected, anything may remain on the card, or the
   cause is uncertain, leave the file in place and stop for investigation.
4. Repeat S0 and review all prerequisites before scheduling a new active
   stage. Never use marker removal to restore card retries.

## What to send back

| File | What to review |
| --- | --- |
| `summary.md` | Check the stage outcome, MGM count and any possible test material left on the card. |
| `manifest.json` | Confirm the backend, simulator model when applicable, build details and coverage. |
| `matrix.csv` | Check the result of each operation for each selected pair. |
| `events.jsonl` | Match a case ID to slot snapshots and the ordered, filtered APDU trace. |

In the APDU records, `le=-1` means the field was absent. For short commands,
`le=256` represents the encoding `00`. Every command must show
`extended=false`. RSA-2048 and RSA-3072 signing commands use two records with
`chained=true`. The frame response length includes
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

## Recorded comparison on v0.11.0

The simulator completed S0 and all 108 write cases. The comparison against
the existing Fusion captures matched all 98 successful hardware cases
across 1,339 recorded `PUT DATA` and `GENERATE` frames. It compared redacted
APDU fields and slot observations, accounting for occupied `9C` on the card
and variable ECDSA response lengths.

RSA-2048 generation succeeds in the default simulator case. A simulated
response loss after commit reproduced the last recorded exchange and the
post-reopen slot inventory. The older hardware RSA-1024 refusal is retained
as historical evidence. The current checker enforces the managed SDK policy
before opening a card backend.
