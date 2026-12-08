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

[CHUID reader]: ../adapters/safenet/adapter.go
[public-object reader]: ../adapters/safenet/public_objects.go
[tag allowlist]: ../adapters/safenet/tags.go
[ISO 7816 statuses]: ../iso7816/status.go
[SafeNet management-key implementation]: ../adapters/safenet/metadata.go
[CLI rotation guide]: CLI.md#management-key-rotation
[key-length validation]: ../piv/admin.go
