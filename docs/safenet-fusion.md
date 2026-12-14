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

The SafeNet public-object reader limits its `6A80` absence handling to the
certificate tags `5FC105`, `5FC10A`, `5FC10B` and `5FC101`, their mirrors
`FFF305`, `FFF30A`, `FFF30B` and `FFF301`, and the CHUID alias `FFF302`. The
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
`7F49` require a successful write. The hardware check covered reads.
Emulator tests cover rejected writes and their readback during reset.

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

[CHUID reader]: ../adapters/safenet/adapter.go
[public-object reader]: ../adapters/safenet/public_objects.go
[tag allowlist]: ../adapters/safenet/tags.go
[ISO 7816 statuses]: ../iso7816/status.go
[SafeNet management-key implementation]: ../adapters/safenet/metadata.go
[CLI rotation guide]: CLI.md#management-key-rotation
[key-length validation]: ../piv/admin.go
