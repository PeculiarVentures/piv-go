# SafeNet eToken Fusion

## CHUID on the tested device

One SafeNet eToken Fusion was tested using `GET DATA` against the standard
CHUID address `5FC102` and the vendor address `FFF302`. CHUID reads worked
without management-key (MGM) authentication. The writes and clears used one
successful authentication with the factory management key. The card reported
16 of 16 MGM retries remaining before the experiment and again afterward.

| Card state or operation | `5FC102` read | `FFF302` read |
| --- | --- | --- |
| Original empty state | `6A80` | `6A80` |
| Valid test CHUID written through `FFF302` | `9000`, first payload hash | `9000`, same first payload hash |
| Different valid test CHUID written through `5FC102` | `9000`, second payload hash | `9000`, same second payload hash |
| Empty `53 00` written through `5FC102` | `6A80` | `6A80` |
| Empty `53 00` written through `FFF302` in a separate clear test | `6A80` | `6A80` |
| Read after reconnecting following cleanup | `6A80` | `6A80` |

The matching SHA-256 hashes show that the two addresses exposed the same public
response after each successful write. Both clears returned the public view to
its original observable state. The measurements cover one device and its public
responses. The underlying storage layout, physical erasure and behavior on
other firmware remain unverified.

## How the adapter interprets reads

The adapter first reads `5FC102`. A direct `6A82` or `6A80` from the standard
`GET DATA` makes it try `FFF302`. A direct `6A80` from the alias is reported as
`6A82` (file not found). Security statuses, transport failures and failed
`GET RESPONSE` continuations remain visible. An alias response of `6A88`
retains its original status. `piv info` suppresses CHUID read warnings only for
confirmed absence on SafeNet. See the [CHUID reader] and the
[public-object reader].

The common SafeNet public-object reader limits its `6A80` absence handling to the
certificate tags `5FC105`, `5FC10A`, `5FC10B` and `5FC101`, their mirrors
`FFF305`, `FFF30A`, `FFF30B` and `FFF301`, and the CHUID alias `FFF302`.
On Fusion, a retired-slot read also accepts a direct `6A80` from the
two [mapped objects](#managed-key-import) for that slot. The
standard CHUID fallback is specific to the CHUID reader. In general ISO 7816
status handling, `6A80` means wrong data. An absent certificate or public-key
template leaves private-key presence unknown unless there is separate evidence
from the card. See the [tag allowlist], [ISO 7816 statuses] and the
[public-key lifecycle](public-key-lifecycle.md).

## Empty public objects during reset

On 2026-12-11, a read-only PC/SC check on a SafeNet eToken Fusion PIV returned
direct `6A80` with no data for the CCC (`5FC107`), both views of slots `9D`
and `9E`, and additional mirrors advertised by `DF34`, including `FFF30D`
and `FFF310`. Both CHUID addresses and both views of the populated `9A`
and `9C` slots returned data. The check used no credentials or writes.

For readers identified as SafeNet or eToken Fusion, the adapter accepts a
direct `6A80` from `GET DATA` for the CCC during reset and for public mirrors
advertised by `DF34` that the cleanup sequence clears. The dedicated
`9E` mirror clear uses the same readback path and the existing public-object
rule for `FFF301`, including on a card that omits that tag from `DF34`.
Initialization with container cleanup uses the same mirror rules.

If the original `PUT DATA 53 00` returns an attested `6A80`, `6A82`,
or `6A88`, the adapter reads back the object. An attested absence response
from the original `GET DATA` or a complete, attested read of `53 00`
completes the clear. A populated object or an unverified read stops the
operation. Clears of the vendor generation containers `7F48` and
`7F49` require a successful write. The [reset hardware checks](#reset-and-credential-hardware-checks)
exercised `6A82` write rejections followed by confirmed absence. Emulator
tests also cover rejected writes and their readback during reset.

## Management-key retry status and rotation

The SDK reads the SafeNet credential metadata object `FF840B` without
authenticating. TLV `9A` gives the configured maximum number of retries and
`9B` gives the remaining count. The `piv mgm status` command reports the
remaining count and blocked status. If the first metadata read returns `6881`
(logical channel not supported), the adapter selects the SafeNet admin applet
and retries the read within the same PC/SC transaction. The SDK leaves missing
counts unknown. See the [SafeNet management-key implementation].

In a separately reported incident, a card accepted a raw management-key update
whose value was too long for the declared algorithm. Afterward, the old key
stopped authenticating, the replacement never became usable and the retry
counter stopped functioning. The report describes the observable outcome. The
card's internal state and the firmware failure mechanism remain unknown.

Avoid raw writes of malformed management-key values. `piv mgm rotate` and the
SafeNet adapter require AES-128 with exactly 16 bytes for a **new** key. They
validate the algorithm and length before writing to the card. That protection
comes from the CLI and SDK. A raw APDU bypasses these checks. See the
[CLI rotation guide], [key-length validation] and the
[SafeNet management-key implementation].

### Wrong management key on the tested Fusion PIV

In the 2026-12-14 hardware run, the first `GENERAL AUTHENTICATE` returned
`9000` and the second returned a direct `6985` after the checker presented
an incorrect AES-128 MGM response. The checker read the MGM counter before
and after the attempt in the same PC/SC transaction and observed
`16/16` → `15/16`. Authentication with the correct MGM then succeeded and
restored `16/16`.

`6985` denotes unsatisfied conditions of use. The SDK preserves the original
status in the returned error chain. For this check, the direct response
from the second authentication command and the one-attempt decrease
together established the rejection. The observation covers the tested
Fusion PIV device and authentication phase.

## Certificate lifecycle on the tested device

On 2026-12-08, the SafeNet certificate checker at revision `df65413`,
based on `14ac1c0`, passed on one SafeNet eToken Fusion over PC/SC in slot
`9C` with an existing P-256 signing key. The host ran macOS arm64, Go
1.25.0 and OpenSSL 3.6.0. The device firmware was unrecorded.

| Check | Result |
| --- | --- |
| Initial read | Standard object `5FC10A` and mirror `FFF30A` each exposed the same 77-byte public-key template. Both showed certificate absence. PEM and DER export yielded the same P-256 key. |
| Managed import and replacement | The 355-byte DER certificate and its 354-byte renewal both read back byte for byte through the standard and mirror addresses after reconnect. |
| Identical reimport and wrong-key rejection | The identical certificate returned `changed=false`. A certificate for a different P-256 key was rejected as a key mismatch. Each operation sent zero management authentication and zero `PUT DATA` APDUs. Both raw objects remained byte-identical. |
| Certificate-only deletion | Both addresses showed certificate absence after reconnect. Each returned a 104-byte recovered public-key template matching the original key. OpenSSL verified fresh signatures with that key before the first write and after deletion. |

The run ended with the original certificate state (absent) confirmed at both
addresses. The stored template representation changed from 77 to 104 bytes
as part of certificate-only deletion and public-key recovery. Observed retry
counters stayed at 16/16 for the management key and 5/5 for the PIN. This run
qualifies the tested P-256 certificate workflow. Private-key import and
storage limits remain separate qualification work.

## Retired-slot certificates

For readers identified as SafeNet Fusion or eToken Fusion, the SafeNet
adapter supports managed certificate changes in slots `82`–`95`. Set
`adapters.WithReaderName` on SDK sessions. Use `PutCertificate` for
installation and renewal, `ReadCertificate` for export and
`DeleteCertificate` for certificate-only removal. `CertificateChangeNeeded`
previews a change. `ApplyCertificateChange` repeats the checks inside the
write transaction and reports whether the certificate changed.
[CLI examples](CLI.md#managing-a-certificate-in-a-fusion-retired-slot)

The adapter checks both [mapped objects](#managed-key-import) before
management authentication. A public-key template in just one view can
establish a match. If both views expose matching templates, including
recovered ones, a certificate write could replace the only copy. Before
writing, the adapter therefore requires the token label at `5FFF12` to
be `eToken Fusion NFC PIV` or `Token Fusion NFC PIV`. A missing or
unrecognized label stops installation with
`adapters.ErrCertificateKeyStorageUnavailable`. A direct `6A82` on the
label read provides no evidence about the slot's storage layout.

The same two labels allow later comparisons against the public key of
an identical certificate exposed by both views when no template remains.
The adapter still verifies both views after writing because identical
bytes can also come from independent objects. A private-key operation is
needed to prove possession.

Certificate changes write only the selected standard object and mirror.
With independent objects the mirror can retain the template while the
standard object holds the certificate. When both addresses share a
certificate, removal writes a recovered key template through the mirror
and checks both views. It never clears `7F48` or `7F49` in the generation
container. After an interrupted change, reconnect and inspect both the
certificate and the public key before deciding whether to retry.

### Interrupted renewal with independent certificate copies

If both objects start with the same certificate and no separate template,
renewal writes the standard object first. If the mirror still holds the old
certificate, the adapter replaces it with a recovered public-key template.
An interruption between these writes can leave two different certificates
for the same key. A repeat import can then fail with
`adapters.ErrCertificateKeyUnavailable` even when the standard object
already holds the requested certificate.

Reconnect and inspect both objects. Save the desired certificate and
compare both public keys with the expected key. If they agree and the
adapter accepts certificate-only removal, use `DeleteCertificate` to
preserve a template, verify the public key again and install the desired
certificate. Stop on conflicting keys or unreadable evidence. Do not use
key deletion or a slot reset to recover a certificate.

### Qualification scope

| Environment | Slot and algorithm | Observed storage behavior |
| --- | --- | --- |
| Physical Fusion, 2026-12-08, applet version unrecorded | `9C`, P-256 | Both addresses returned the same certificate, renewal and recovered key. [Hardware results](#certificate-lifecycle-on-the-tested-device) |
| Physical Fusion, 2026-12-14, applet version unrecorded | `9C`, P-256 | In each completed workflow, installation used a chained write to `5FC10A`. Certificate removal wrote `FFF30A`. All write frames returned `9000`. |
| Physical Fusion, 2026-12-23, admin `v4.00` | `9D`, P-256, P-384, RSA-2048 and RSA-3072 | Vendor import exposed public templates through `FFF30B`. These captures do not establish alias behavior for retired certificates. |
| `fusion-public@1`, simulated admin `v4.00` | Every slot `82`–`95` with P-256, P-384, RSA-2048 and RSA-3072 | Each pair shares one cell. Changes through either address appear in both views after reopening. |

The [simulator matrix](../emulator/sim/fusion_retired_certificate_test.go)
covered 80 slot and algorithm combinations. After each change the test
reopened the card, checked both views and verified a signature with the
original key. It also checked the adjacent retired slots. The two special
mirror mappings are `82` → `FFF30E` and `83` → `FFF327`.

A separate offline check reused only the four public templates read
from `FFF30B` in the vendor captures. It paired each with newly issued
test certificates at all 20 retired addresses. Installation, identical
reimport, renewal, removal and reinstallation succeeded in 320 cases
across four layouts (standard only, mirror only, two independent copies
and shared storage). These checks compared public keys and DER bytes.
They did not exercise the physical private keys.

In a separate fault-injection check on slot `83`, a test transport
dropped one reply per run during a write or subsequent verification.
Across 68 interruptions, the adapter returned `Unknown`, sent no further
commands and left at least one readable copy of the public key. A failed
`GET RESPONSE` cannot prove absence, even if it returns `6A82`.

**Physical qualification of all 20 retired slots is pending.** On a
disposable Fusion, record the admin version, slot and algorithm. Compare
both addresses and neighboring slots after installation, renewal and
certificate removal. Reconnect after each change, compare exported DER
when present and verify a fresh private-key operation against the original
public key. Record only selectors, status words and comparison results.

## RSA public templates written by the vendor module

For slot `9D`, SafeNet's PKCS#11 module wrote RSA-2048 and RSA-3072
templates to `FFF30B` with the nested `7F49` length two bytes short.
Reassembling `GET DATA` and `GET RESPONSE` reproduced the written bytes.
The outer `53` values were 275 and 403 bytes long, respectively.
Each template held a full-width modulus, exponent 65537 and the trailer
`71 01 00 FE 00`. [RSA public template evidence](https://github.com/PeculiarVentures/piv-go/issues/67)

With a reader name containing `SafeNet Fusion` or `eToken Fusion`, the adapter
recognizes this exact layout in the [mapped standard and mirror objects](#managed-key-import)
for all 24 PIV key slots, including retired slots `82`–`95`. SDK callers
can pass the reader name with `adapters.WithReaderName` when creating a
session. The adapter decodes a
copy with the corrected nested length using the standard parser and retains
the original bytes for comparisons. It reports a stored public key and an
absent certificate for this layout. Generic `piv` key reads use strict BER
and reject the short template. A template moved to the
mirror during certificate installation uses canonical BER lengths. RSA-3072
is available for certificate matching and key recovery during certificate
removal on primary and retired Fusion slots.

The only physical captures of this layout are from the `9D` mirror.
An offline check replayed the captured public response fragments for both
RSA sizes at each retired slot's addresses. Reads returned the expected
modulus and exponent in all 120 cases across three storage layouts
(standard only, mirror only and both). Simulator tests also exercise
`DeleteKey` and `ResetSlot` with synthetic keys in this format. The SDK
continues to write canonical lengths during import.

On a disposable Fusion, check both `5FC10B` and `FFF30B` after a vendor
import into `9D`, then repeat with the mapped objects of a retired slot
if the module permits it. For each RSA size, verify the public key and
confirm that both objects are empty after deletion and reconnection.

## Reset and credential hardware checks

On 2026-12-14, one SafeNet eToken Fusion PIV completed both the standard
workflow and the workflow with deliberate credential failures over PC/SC on
macOS (`darwin/amd64`, Go 1.26.7). The checker branch was based on
`877c217`. Firmware and the exact build revision were unrecorded.

| Check | Result |
| --- | --- |
| P-256 and certificate lifecycle in `9C` | The exported public key matched the generated key. The installed certificate read back byte for byte after reconnecting. The same key verified signatures before and after certificate deletion. Deleting the key then left both public objects empty. |
| PIN, PUK and MGM changes | All three changes succeeded. The new PIN and MGM authenticated, and subsequent operations used the new PUK. |
| Incorrect MGM | One attempt returned `6985` and reduced retries from `16/16` to `15/16`. The correct MGM restored the counter. |
| Incorrect PUK | One CHANGE REFERENCE DATA returned `63C4` and reduced retries from `5/5` to `4/5`. A successful change with the correct PUK restored `5/5`. |
| PIN block and unblock | Five incorrect attempts returned `63C4` through `63C0`. The PIN status reached blocked at `0/5`. A single RESET RETRY COUNTER with the working PUK restored `5/5`, and the installed PIN verified. |
| Reset with a key and certificate, then reset after clearing | Both resets succeeded in each completed workflow. Each reset received nine `6A82` responses to `PUT DATA 53 00`, and each matching `GET DATA` also returned `6A82`. All 48 clears using `7F48` or `7F49` returned `9000` per reset. Both CHUID views returned `6A80` after reconnecting. |
| Initialization and final state | Initialization restored readable CHUID at both addresses. A new P-256 key was generated and read back in `9C`. Factory credentials were restored, with PIN and PUK at `5/5` and MGM at `16/16`. |

The comparison of the `9A` public key before and after `9C` deletion was
skipped because the initial read exposed no public key in `9A`.

### Simulator reset behavior

Before [#73](https://github.com/PeculiarVentures/piv-go/issues/73), an
empty `fusion-public@1` image failed at the first key clear. With the
initial PIV selection counted as frame 1, management authentication
succeeded at frames 2 and 3. The adapter selected the admin applet on
channel 1 at frames 4 and 6. During discovery, `determineTokenStructure`
reselected PIV on channel 0 at frame 12. The simulator discarded management
authorization, so frame 112 (`FF900E 7F48 00`, slot `9E`) returned `6982`.
The same failure occurred after import into `9E` or `83`.

The [hardware reset results](#reset-and-credential-hardware-checks) support
keeping management authorization through discovery. The exact lifetime
of that authorization on the card was not measured. The simulator permits
the PIV reselection to retain it only within the transaction that both
authenticated the management key and selected the admin applet.

The four successful reset traces from 2026-12-14 cover a populated slot
and a repeat reset in each of the two workflows. All four contain the
same 221 exchanges from the first management challenge through the final
management authentication. This excludes the checker's preliminary reads.
The traces record command headers, object selectors and empty-clear tags
where applicable, and response status words. They omit credential and key
payloads.

All 48 component clears returned `9000`. Clearing the CCC (`5FC107`) with
`53 00` also returned `9000` without an immediate readback. Reading the
[empty CCC](#empty-public-objects-during-reset) after reopening returned
`6A80`. The nine clears at `0101`, `0100`, `0102`, `0500`,
`6010`, `6011`, `3001`, `6030` and `9000` each returned `6A82`. A direct
`GET DATA` for the same selector immediately followed each rejection and
also returned `6A82`.

The final credential update writes an AES-128 management key to `FF840B`
and verifies it through a fresh authentication. The simulator accepts
only a short, unchained command with a 16-byte key. Its rejection of
malformed updates is a model constraint. A [physical card may accept a
malformed key](#management-key-retry-status-and-rotation). Use the
[SDK reset workflow](emulator.md#fusion-token-reset) on a disposable
virtual card.

An offline check filled all 24 slots in separate runs for P-256, P-384,
RSA-2048 and RSA-3072. All eight simulator resets (initial and repeat)
matched the four hardware traces across all 221 exchanges on the recorded
fields. After reopening, all 24 containers were empty and signing with
the previous keys failed.
In a separate P-256 run, the simulator dropped one response per reset
after committing each of the 48 component clears or one of the three
credential updates. In all 51 cases the SDK reported `Unknown` and sent
no further commands. Reopening confirmed the changes up to and including
the interrupted command.

## Vendor key import and deletion

On 2026-12-23, one SafeNet eToken Fusion running IDPrime PIV with admin
applet `v4.00` was tested on macOS arm64 using SafeNet eToken PKCS#11 10.9
and OpenSC 0.26.1. The firmware version was unrecorded. The vendor module
authenticated the management key and wrote each key component separately to
`FF900D` for an empty `9D`. It then wrote the public mirror `FFF30B`.

| Key | Vendor algorithm | Import result | Public mirror readback |
| --- | --- | --- | --- |
| P-256 | `11` | `9000` | 77 bytes |
| P-384 | `14` | `9000` | 109 bytes |
| RSA-2048 | `07` | `9000` | 279 bytes, `6117` before GET RESPONSE |
| RSA-3072 | `05` | `9000` | 407 bytes, `6197` before GET RESPONSE |
| RSA-4096 | `30` | `6A80` at the final fragment of the first component | Unmeasured |

For successful imports, metadata changed from `8A=03`, `80=FF`, `9D=00`
to `8A=05`, `80` set to the vendor algorithm, `9D=AA`. The mirror matched
the write byte for byte, including undersized nested `7F49` lengths in both
RSA mirrors. The operator checked the public keys against OpenSSL. The
chained writes used short `Le=00` on intermediate frames. Empty vendor
SELECT on channel 2 returned 105 bytes of FCI.

In the four deletion captures, the module cleared `FF900D` with `7F48 00`
then `7F49 00`, followed by `53 00` at `FFF30B`. All three writes returned
`9000`. Both successful imports and deletions were followed by a malformed
GENERAL AUTHENTICATE request that returned `6A80`. That status belongs to
the authentication request. In separate post-deletion checks the operator
reported empty metadata, `6A80` on mirror reads, and `6A86` for an
unauthenticated EC operation that had returned `6982` before deletion.

The [Fusion simulator](emulator.md#safenet-etoken-fusion) uses these
observations for `9D`. It models the same import protocol for `9A`, `9C`,
`9E`, and retired slots `82`–`95`. It assumes an empty destination,
consecutive component writes, publication on the last valid component,
discard of interrupted staging, and PIN authorization for modeled private
operations. PIN-authorized private operations on imported keys and import
outside `9D` remain unqualified on hardware. The RSA-4096 result applies
to this vendor encoding and request. Generation support is established
separately from the import captures. [Import and deletion APDU evidence](https://github.com/PeculiarVentures/piv-go/issues/69)

An offline replay used the five import and four deletion captures, with
matching initial slot and CHUID sizes and 18 authentication replies
recomputed using simulator challenges and test credentials. All 329 status
words and response lengths matched. All 52 PUT DATA responses and six
target public read fragments matched byte for byte. Metadata fields `83`,
`8A`, `80` and `9D` matched across 105 `FF90xx` reads. In total, 111 complete
responses matched byte for byte. Other response differences included
synthetic device data, opaque descriptors, DF39, challenges, and neighboring
objects.

## RSA-3072 signing transport

On 2026-12-24, a Fusion with admin applet `v4.00` was tested on macOS arm64
over T=1 with a synthetic RSA-3072 key imported in slot `83`.

| `GENERAL AUTHENTICATE` form | Result |
| --- | --- |
| One extended APDU, `00 87 05 83`, `Lc=394` | No response. The reader reported a mute card until it was reinserted. Observed once and not repeated. |
| `10 87 05 83` with 216 bytes, then `00 87 05 83` with 178 bytes | `9000` for the first fragment, then `6188` and a 384-byte signature. OpenSSL verified it. |

The tests do not show whether the card, reader or macOS driver causes the
failure. `adapters.NewRuntime` therefore configures Fusion sessions to chain
all RSA private operations. Take the client from `runtime.Session.Client`.
A client created separately with `piv.NewClient` keeps the extended form for
RSA-3072 unless you call `WithRSACommandChaining`. Other devices keep their
existing framing. The Fusion simulator rejects an extended private-key
command as unmodeled.

## P-384 generation setup

On 2026-12-24, the same card refused to generate P-384 in `9A` with `6A80`
when `GENERATE` was sent without curve parameters. P-256 generation in the
same slot succeeded after writing its six parameters. The refused attempt left
no public object, but the slot metadata changed to `8A=04`, `80=14`, `9D=00`.
The adapter now writes the six P-384 parameters to the slot's `FF90xx` object
before `GENERATE`, in the order used by vendor import.

## Lost RSA-2048 generation response

On 2026-12-24, RSA-2048 generation on the same card created the key, but the
host never received the response. This happened in `9A` with this SDK and in
`9D` with the vendor PKCS#11 module, whose `SCardTransmit` failed with
`0x80100016` after five seconds. The slot metadata then read `8A=05`, `80=07`,
`9D=55`. Both runs used the same macOS host and reader. The cause is not
confirmed, but the timing suggests a timeout in the reader or its driver.

The lost response held the only copy of the public key, so the new key is
unusable. `GenerateKey` returns an `adapters.SlotMutationError` with stage
`adapters.StageGenerateKey`. On a new connection, `FusionHasGeneratedKey`
reports whether the slot metadata describes a generated key of the requested
algorithm. It cannot tell a new key from a generated key of the same algorithm
that was in the slot before. Reads may fail at first: after the vendor run,
the first one failed and the next succeeded.

`piv key generate` makes this check itself, with up to three attempts, and
reports the key it finds. It does not delete the key or generate again. On
2026-12-24, it found the key in `9D` on the same card after the response was
lost again. `piv key delete` then returned the slot to its empty state.

## Managed key import

The SafeNet adapter and `piv key import` accept any of the 24 PIV key slots
when empty. The reader must identify as SafeNet Fusion or eToken Fusion, with
admin applet `v4.00`, default PIN and touch policies, and a 16-byte AES-128
management key. Supported keys are P-256, P-384, and two-prime RSA-2048 or
RSA-3072 with public exponent 65537. The command uses one management
authentication in the import transaction. It requires empty slot metadata
and empty standard and mirror public storage before writing. A missing
public object alone provides no evidence of private-key absence.

The adapter selects the component and metadata object, standard certificate
object and public mirror using the same slot reference throughout the import.
Ranges in each row advance together in hexadecimal order.

| Slot | Components and metadata | Standard object | Public mirror |
| --- | --- | --- | --- |
| `9A` | `FF900A` | `5FC105` | `FFF305` |
| `9C` | `FF900C` | `5FC10A` | `FFF30A` |
| `9D` | `FF900D` | `5FC10B` | `FFF30B` |
| `9E` | `FF900E` | `5FC101` | `FFF301` |
| `82` | `FF9010` | `5FC10D` | `FFF30E` |
| `83` | `FF9011` | `5FC10E` | `FFF327` |
| `84`–`95` | `FF9012`–`FF9023` | `5FC10F`–`5FC120` | `FFF310`–`FFF321` |

The import and deletion captures contain 101 metadata replies for these
24 objects. In every reply, field `83` matched the listed slot. Only `9D`
has captured vendor import writes. The remaining slots use the Fusion
simulator's mirror mappings and still require hardware qualification.
After verifying empty key metadata, import accepts direct `GET DATA`
responses of `6A82`, `6A88` or `6A80` for the selected slot's standard
object and mirror as evidence of public-object absence. A complete
`53 00` also establishes an empty object. A failed `GET RESPONSE` cannot
establish absence. Retired-slot inspection and export read both
objects. A key can be present in just one of them. Conflicting keys or an
unreadable copy block export. Tests exercise separate objects as well as
the simulator's shared storage.

The adapter writes a canonical public template to the selected mirror.
It requires `83=<slot>`, `8A=05`, `80=<vendor algorithm>`,
and `9D=AA` in the post-import metadata, and checks that the mirror matches
the write byte for byte. Generated keys retain their separate `9D=55`
metadata check. The SDK splits chained PUT DATA at 216 bytes and omits Le on
intermediate frames. The vendor capture used intermediate `Le=00`. Confirm
the SDK framing, canonical RSA template, and single authentication on
hardware. [Managed import evidence and qualification](https://github.com/PeculiarVentures/piv-go/issues/68)

For `9D`, all 38 PUT DATA frame shapes and response statuses from the SDK
using fresh synthetic keys matched the four vendor captures after masking per-key
fields and accounting for four omitted intermediate Le bytes and two
corrected RSA inner lengths. The adapter accepted all eight captured slot
metadata replies from before and after import. The SDK performs one
management authentication and checks both public objects for absence. The
vendor capture showed two authentications. After reopening the simulator,
public-key readback and signature verification passed for all four algorithms.

An independent SDK check on `fusion-public@1` exercised all 96 combinations
of 24 slots and four algorithms. Each run populated all 24 slots with
distinct synthetic keys for one algorithm. Every occupied slot refused a
second import without any writes. After reopening each simulated card, all
96 public keys matched their inputs and all PIN-authorized signatures
verified on the host. The check then alternated single-slot deletion and
reset across slots, verified the other 23 public keys after each clear,
and repeated import, reopen and signature verification. These results
cover the simulator only.

On an interrupted import, inspect the slot before retrying. The SDK reports
the failed stage and whether the key or public storage may have changed. SDK
APDU logging suppresses payloads during managed Fusion import. Custom
transport implementations are responsible for their own logging.

| Device and slot | Algorithm | Vendor hardware result | Managed SDK and CLI hardware qualification |
| --- | --- | --- | --- |
| Fusion, admin `v4.00`, `9D` | P-256 | Import and mirror readback passed | Pending |
| Fusion, admin `v4.00`, `9D` | P-384 | Import and mirror readback passed | Pending |
| Fusion, admin `v4.00`, `9D` | RSA-2048 | Import and mirror readback passed | Pending |
| Fusion, admin `v4.00`, `9D` | RSA-3072 | Import and mirror readback passed | Pending |
| Fusion, admin `v4.00`, `9A`, `9C`, `9E` | All four | No import writes captured | Pending |
| Fusion, admin `v4.00`, `82`–`95` | All four | No import writes captured | Pending |

Start hardware qualification with a disposable card and an empty `9D`.
For each slot and algorithm, use a fresh test key. After reconnecting,
compare the public key and independently verify a PIN-authorized operation
appropriate for that slot. Delete the test key, inspect the empty slot and
re-import. Compare neighboring slot objects before and after the test.
Repeat on another primary slot and on `82`, `83` and `95` before expanding
the matrix. Record each result separately. RSA-4096 remains unsupported.

## Single-slot recovery

After a failed import or deletion, reconnect to the same reader and run
`piv slot show <slot>`. On Fusion, this reads the public objects and reports
`fusion_container_state` separately. The SDK's `FusionSlotStatus` selects
the admin applet and checks its version and the slot reference without
management authentication.

| Container state | Interpretation |
| --- | --- |
| `present` | The vendor container is occupied. The key may be incomplete or unusable even if the public key is readable. |
| `absent` | Metadata confirms `83=<slot>`, `8A=03`, `80=FF` and `9D=00`. Both public objects must also be empty for import. |
| `unknown` | Check `fusion_container_error` for the reason. Stop and investigate before retrying. |

Only clear the slot if you intend to discard its contents, including any
certificate. `key delete` and `setup reset-slot` share the same operation
on Fusion. For retired slots the adapter checks admin `v4.00` and the
selected slot's metadata before writing. It clears populated public
objects, then writes empty `7F48` and `7F49` to the selected component
object. Success requires a fresh read of the empty metadata and confirmation
that both public objects are empty. The SDK never retries a failed mutation
automatically.

### Interrupted imports and unknown metadata

For retired slots, planning and applying a deletion or reset both require
a verified slot reference and a recognized empty or occupied container.
Unexpected or unreadable metadata stops the operation before management
authentication or writes. Primary slots retain their existing preflight,
which does not require a recognized container state before clearing.
All Fusion slots require verified empty metadata after clearing.

All 80 retired-slot metadata replies in the import and deletion captures
describe empty containers. The simulator discards incomplete component
writes on disconnect. It also models a key committed before the mirror
was written. The card's behavior between those steps remains unverified.

For [hardware qualification](https://github.com/PeculiarVentures/piv-go/issues/68),
use a disposable card and fresh test keys in `9D` and `83`. Interrupt
separate imports after the first component, partway through the components,
after the last component and after the mirror write. Reconnect after each
interruption. Record the status words, metadata fields `83`, `8A`, `80`
and `9D`, and the state of both public objects. Omit credentials and
private components from reports. If the state is recognized, test
single-slot cleanup and verify neighboring keys. If the state is unknown,
preserve the observations and stop before making further changes.

### Handling an already empty public object

The [full-reset hardware checks](#reset-and-credential-hardware-checks)
recorded nine `PUT DATA 53 00` → `6A82` responses per reset. A direct
`GET DATA` for each of those objects also returned `6A82`. Single-slot
cleanup applies the same check. For example, clearing the standard
object can also empty the mirror when both share storage.

| Response during Fusion cleanup | Action |
| --- | --- |
| Direct `GET DATA` for a mapped public object returns `6A82`, `6A88` or `6A80` | Treat that public object as absent. This says nothing about the private component. |
| Direct `PUT DATA 53 00` returns one of those statuses | Immediately read the same object. Continue only after confirmed absence or a complete empty `53 00`. Never repeat the write automatically. |
| `GET RESPONSE` fails, the read is unverified, or the object is still populated | Stop. The response does not establish that the object is empty. |
| `7F48` or `7F49` clear returns `6A82`, or required `FF90xx` metadata is missing | Stop. Component clears require success and empty metadata must be read back. |

The hardware observations cover full reset. The shared-storage case for
single-slot cleanup is tested by injecting responses in the simulator.

In the four vendor deletion captures for `9D`, the module cleared the
components first and the mirror last. The SDK used the same three clear
commands in the simulator, in a different order, and also cleared the
populated standard object. The order and extra write need hardware testing.

Generation remains limited to primary slots. To retain the private key,
use [certificate-only removal](#retired-slot-certificates). A
[full reset](#simulator-reset-behavior) erases other slots as well.

[CHUID reader]: ../adapters/safenet/adapter.go
[public-object reader]: ../adapters/safenet/public_objects.go
[tag allowlist]: ../adapters/safenet/tags.go
[ISO 7816 statuses]: ../iso7816/status.go
[SafeNet management-key implementation]: ../adapters/safenet/metadata.go
[CLI rotation guide]: CLI.md#management-key-rotation
[key-length validation]: ../piv/admin.go
