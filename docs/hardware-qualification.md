# Hardware qualification

Use the `test/hardware-qualification` branch to collect comparable evidence on a dedicated test card and its simulator. Both checkers use the SDK in this checkout, the same exclusive PC/SC backend and the same report format.

| Test device | Operator guide | Tracking issue |
| --- | --- | --- |
| Non-FIPS YubiKey 5C NFC 5.7.4 | [YubiKey runbook](yubikey-hardware-check.md) | [#117](https://github.com/PeculiarVentures/piv-go/issues/117) |
| SafeNet eToken Fusion with admin applet v4.00 | [Fusion runbook](fusion-hardware-check.md#additional-v400-qualification-for-issue-100) | [#100](https://github.com/PeculiarVentures/piv-go/issues/100) |

## Get started

Use [Go and the platform PC/SC dependencies](../README.md#requirements). In a fresh checkout, run the following commands from the repository root.

```sh
git fetch origin test/hardware-qualification
git switch --track origin/test/hardware-qualification
work=$(mktemp -d)
echo "$work"
./scripts/qualify.sh yubikey --out "$work/yk-sim"
./scripts/qualify.sh fusion --out "$work/fusion-sim"
```

These examples run S0 on fresh in-memory simulators. The launcher records the Git revision and whether the worktree has local changes. In a native Windows terminal, use `go run -buildvcs=true ./cmd/yubikey-check` or `go run -buildvcs=true ./cmd/fusion-check` with the same checker flags. Keep the commit ID with the handoff if the Go tool omits VCS information.

For a physical run, close competing smart-card applications, disable raw tracing, leave the card in the reader and follow the appropriate runbook. **Use a dedicated disposable device.** A wrong credential can spend a retry. Each checker requires separate authorization for a destructive reset. Stage numbers are local to each checker.

## Share evidence

Use a **new directory** under a private parent for every invocation. Review `summary.md` and `possibly_remaining` before continuing. On a stop, keep the partial evidence, avoid retries and arrange a review of the device state. A transport error may follow a committed write.

Send only the reviewed `evidence.zip` through a private channel. Keep reader names, serials, terminal transcripts, credentials and raw APDU logs local. The ZIP is unencrypted. There is no automatic upload.

| Schema 2 file | Interpretation |
| --- | --- |
| `manifest.json` | Tool, stage, backend, build information, counts, stop reason and possible remaining material |
| `matrix.csv` | Stable case IDs, selected work, operation, slot, algorithm, checks, cleanup, failures and linked issues |
| `events.jsonl` | Ordered observations and exchanges grouped by case. APDU records contain framing, status and length. Fixed public SELECT commands can include their encoded bytes. |
| `summary.md` | Outcome by case, issue links, warnings and possible residue |
| `object-list.json` | YubiKey S1 only. Standard CLI object inventory with a generic reader label. |

Compare runs from the same revision and stage by `case_id`, operation, slot and algorithm. In the events, compare command order, framing, direct status words, continuations and verification results. A length of `-1` for Le means it was absent. A short Le of 256 is encoded as `00`. Do not compare randomized key material or ECDSA lengths byte for byte.

- `COMPLETE` means the run reached its end. A `PASS` can include expected refusals and comparison probes whose measured status needs review.
- `SKIPPED` includes rejected operations or missing simulator support. Check the per-operation result and events. `UNMODELED` provides no physical-card status.
- `STOPPED` means a guard, operation or output failure interrupted collection. Inspect `FAIL`, `NOT_RUN` and any possible residue.
- `UNVERIFIED` means the private operation returned data but a public key was unavailable to verify the signature.

Keep simulator results separate from PC/SC captures. Update the hardware matrix and simulator regression expectations only after reviewing evidence from the exact physical model and firmware.
