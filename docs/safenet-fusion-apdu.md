# SafeNet eToken Fusion PIV APDU reference

Use this reference to identify a Fusion exchange, decode a slot or implement
a compatible client. It describes the tested IDPrime PIV profile over PC/SC.
The measured admin applet was `v4.00`. Card firmware was unrecorded.

- **Observed** covers physical exchanges or readbacks, primarily the
  [vendor module captures](safenet-fusion.md#vendor-key-import-and-deletion)
  and the [managed SDK hardware matrix](safenet-fusion.md#hardware-qualification-matrix).
- **Inferred** describes a field meaning or storage relationship consistent
  with those observations. **Unverified** marks open questions.
- **Host policy** describes piv-go's encoding, validation and recovery choices.
  The [emulator](emulator.md#safenet-etoken-fusion) documents its own assumptions.

[Selection](#selection-and-identity) · [Slots](#slot-addresses) ·
[Metadata](#container-metadata) · [Credentials](#credentials-and-authorization) ·
[Generate](#generation) · [Import](#private-key-import) ·
[Sign](#signatures) · [Certificates](#certificate-replacement-and-removal) ·
[Clear](#single-slot-clear) · [Status](#status-and-recovery)

## Reading the templates

Bytes are hex. Counts in prose are decimal and exclude the two status bytes.
`>` sends a command and `<` receives a response. Angle brackets replace variable
or sensitive fields. `T { ... }` means tag T, the definite BER length of the
enclosed bytes, then those bytes. A short APDU's `Lc` counts only that frame's
data. A final short `Le=00` requests up to 256 bytes. Omitted Le has no byte.

Keep PINs, PUKs, management keys, challenge exchanges, private components and
device identifiers out of logs. Import commands carry private key material.
Generation and clearing can destroy existing data before the last command.

## Selection and identity

These independent examples show **observed** response shapes. See the
[initialization fixture](../adapters/safenet/testdata/initialize_token_apdu_trace.txt)
and [identity reader](../adapters/safenet/label.go).

```text
> 00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00   PIV, channel 0
< 61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00
> 01 A4 04 00 0B A0 00 00 03 08 00 00 10 00 02 00      admin, channel 1
< 90 00
> 81 CB DF 30 08                                        admin version
< DF 30 05 76 34 2E 30 30 90 00                         ASCII v4.00
> 02 A4 04 00                                           vendor, channel 2
< 6F 67 84 08 A0 00 00 00 03 00 00 00 A5 5B
  73 4C <76 bytes> 9F 6E 06 <6 bytes> 9F 65 01 <1 byte> 90 00
> 82 CA 01 04 00                                        serial
< 01 04 08 <8 serial bytes> 90 00
```

The 19-byte PIV selection data starts with application template `61`.
The 105-byte vendor file control information (FCI) contains DF name `84`.
The vendor SELECT itself has no AID or Le. Parse the
[serial](../adapters/safenet/serial.go) as `01 04 <length> <value>`.
Do not confuse a leading data tag `61` with a trailing status `61xx`.

| Request | Interpretation |
| --- | --- |
| `00 CB 3F FF 05 5C 03 5F FF 12 05` | Token label. **Observed** 64 response bytes despite Le 5. **Host policy** looks for `80 00 11 01 <length> <text>` or uses printable text. It maps `eToken Fusion NFC PIV` and `Token Fusion NFC PIV` to `IDPrime PIV` for display. |
| `00 CB 3F FF 03 5C 01 7E 00` | PIV Discovery object. **Observed** tag `7E` with application identifier `4F`. |
| `81 CB DF 39 04` | **Observed** four opaque response data bytes. Their meaning is **unverified**. |
| `81 CB DF 35 00` and `81 CB DF 34 00` | Lists of three-byte identifiers for admin objects and public mirrors respectively. See [slot discovery](#slot-discovery) for the two admin objects with reference `9E`. |

**Host policy.** Keep PIV selected on channel 0 for public reads, writes and
authentication. Select admin on channel 1 for proprietary `81 CB` reads.
The [slot inspector](../adapters/safenet/fusion_slots.go) and managed import
require the complete `DF30` TLV above. Some test fixtures simplify SELECT
responses or carry only the version text. The reader name, display label and
admin version serve different purposes. None establishes firmware version.

## Slot addresses

Use the slot reference in P2 of GENERATE and signing commands. Use the
three-byte addresses in object selectors. The component target doubles as a
metadata address, with different commands for reading and writing.

```text
> 00 CB 3F FF 05 5C 03 <standard or mirror> 00     public GET DATA
> 81 CB 3F FF 05 4D 03 <container> 00              metadata GET DATA
> 00 DB 3F FF <Lc> 5C 03 <address> <object> 00     PUT DATA, single frame
```

| Slot | Standard public | Public mirror | Container |
| --- | --- | --- | --- |
| `9A` | `5FC105` | `FFF305` | `FF900A` |
| `9C` | `5FC10A` | `FFF30A` | `FF900C` |
| `9D` | `5FC10B` | `FFF30B` | `FF900D` |
| `9E` | `5FC101` | `FFF301` | `FF900E` |
| `82` | `5FC10D` | `FFF30E` | `FF9010` |
| `83` | `5FC10E` | `FFF327` | `FF9011` |
| `84` | `5FC10F` | `FFF310` | `FF9012` |
| `85` | `5FC110` | `FFF311` | `FF9013` |
| `86` | `5FC111` | `FFF312` | `FF9014` |
| `87` | `5FC112` | `FFF313` | `FF9015` |
| `88` | `5FC113` | `FFF314` | `FF9016` |
| `89` | `5FC114` | `FFF315` | `FF9017` |
| `8A` | `5FC115` | `FFF316` | `FF9018` |
| `8B` | `5FC116` | `FFF317` | `FF9019` |
| `8C` | `5FC117` | `FFF318` | `FF901A` |
| `8D` | `5FC118` | `FFF319` | `FF901B` |
| `8E` | `5FC119` | `FFF31A` | `FF901C` |
| `8F` | `5FC11A` | `FFF31B` | `FF901D` |
| `90` | `5FC11B` | `FFF31C` | `FF901E` |
| `91` | `5FC11C` | `FFF31D` | `FF901F` |
| `92` | `5FC11D` | `FFF31E` | `FF9020` |
| `93` | `5FC11E` | `FFF31F` | `FF9021` |
| `94` | `5FC11F` | `FFF320` | `FF9022` |
| `95` | `5FC120` | `FFF321` | `FF9023` |

**Observed.** Metadata links all 24 containers to their slot references.
The four primary references are `9A` (authentication), `9C` (signature), `9D`
(key management) and `9E` (card authentication). Retired references start
with **`82` → `FFF30E` and `83` → `FFF327`**. Only from `84` through `95`
do the mirrors form a consecutive run beginning at `FFF310`.

### Slot discovery

**Observed.** All four vendor deletion captures list both `FF840E` and
`FF900E` in `DF35`. Both descriptors contain `83 01 9E`. Only `FF900E`
is the mapped key container and has the key state field `9D`. Resolve
the container by address, then check `83`. Taking the first match for
`83=9E` would select `FF840E` in these captures.

The [Fusion qualification fixture](../emulator/sim/fusion_qualification_test.go)
also lists `FFF301` in `DF34`. The separate [initialization fixture](../adapters/safenet/testdata/initialize_token_apdu_trace.txt)
omits `FF900E` from `DF35` and `FFF301` from `DF34`. **Host policy.**
The [Fusion reset path](../adapters/safenet/initialization.go) handles
`9E` explicitly even if those entries are missing.

### Public storage

**Observed.** Managed imports wrote the public key object only to the
mirror. Both addresses exposed templates in all exercised slots (all
except occupied `9C`).
Certificate changes were visible through both addresses in the tested
`83` and `9C` workflows.
[CHUID](safenet-fusion.md#chuid-on-the-tested-device) also exposed matching
data at `5FC102` and `FFF302` after writes through either address.
In the vendor captures, the metadata read
`81 CB 3F FF 05 4D 03 FF F3 02 00` returned `84 03 5F C1 02` inside
`E2`, explicitly naming the standard CHUID address. The vendor captures
do not establish an equivalent `84` field for each slot mirror.

**Inferred.** These pairs can act as aliases on the tested configuration.
Two empty reads cannot establish aliasing. Matching provisioned reads cannot
distinguish common storage from synchronized copies. **Unverified** on other
cards, firmware and untested write directions. Inspect both views and stop
on conflicting keys. See the [mapping tests](../adapters/safenet/fusion_slots_test.go)
and [retired certificate evidence](safenet-fusion.md#retired-slot-certificates).

## Container metadata

**Observed.** A read of `FF900D` for `9D` returned this shape. Each of
the four fields used for slot inspection has a one-byte value.

```text
> 81 CB 3F FF 05 4D 03 FF 90 0D 00
< E2 16 A0 0E <14 descriptor bytes> 83 01 9D 8A 01 03
  99 02 FF FF 9C 02 FF FF 80 01 FF 9D 01 00 90 00
```

The vendor captures show `E2 16 A0 0E` with 14 descriptor bytes for
`9D` during import and for `9A`, `9C` and `9E` during deletion. All 20
retired containers start with `E2 15 A0 0D` and 13 descriptor bytes in
the deletion captures. Follow the TLV lengths to locate `83`.

Within a mapped container, `83` identifies the slot, `8A` tracks container
status, `80` selects the algorithm and `9D` tracks key state.
The value of `83` happens to equal
the last field's tag in this example. Parse the entire response, including
fields following `E2`. The [parser](../adapters/safenet/keys.go) also accepts
fields inside `E2` or its direct `A1` child.

| `8A` | `80` | `9D` | Evidence and interpretation with matching `83` |
| --- | --- | --- | --- |
| `03` | `FF` | `00` | **Observed** before import and after clear. The SDK calls the container empty. |
| `05` | `11`, `14`, `07`, `05` | `AA` | **Observed** following import of P-256, P-384, RSA-2048 and RSA-3072 respectively. |
| `05` | `11`, `14` | `55` | **Observed** following successful EC generation. |
| `05` | `07` | `55` | **Observed** after a lost RSA-2048 generation reply in `9A`. Both public views were empty. Key usability and attribution to that request are **unverified**. |
| `04` | `14` | `00` | **Observed** after rejected P-384 generation in `9A`. **Inferred** partial preparation. The SDK reports unknown. |
| `05` | any except `FF` | `00` | **Host policy** treats this as occupied. Its origin and usability are **unverified**. |

**Host policy.** Require all four fields exactly once for slot inspection.
Reject a wrong slot reference. Unexpected or unreadable state is unknown.
An occupied container alone cannot prove private-key possession. Conversely,
public absence alone cannot establish that a slot is free.

## Credentials and authorization

**Host policy.** Use one PC/SC transaction on the same connection for
selection, authentication, all fragments, the protected operation and its
readback. A transaction prevents interleaving. It provides no rollback.
**Observed** reset completed across admin selection and PIV reselection
during discovery. **Unverified** how long authorization survives reselection,
transaction boundaries or reconnect. Re-establish the required authorization
for a new operation. See [transaction handling](pcsc-lifecycle.md).

### Counters and PIN operations

**Observed.** Read credential metadata without presenting a secret using
`81 CB 3F FF 05 4D 03 <address> 00`. Tag `9A` gives the configured maximum
and `9B` the remaining attempts. Zero remaining means blocked.

| Credential | Address | Reference | Full counters on the tested card |
| --- | --- | --- | --- |
| Card PIN | `FF8180` | `80` | `9A 01 05 9B 01 05` (5/5) |
| PUK | `FF8181` | `81` | `9A 01 05 9B 01 05` (5/5) |
| Management key (MGM) | `FF840B` | `9B` | `9A 01 10 9B 01 10` (16/16) |

**Host policy.** On a direct `6881` from a credential read, select admin on
channel 1 and retry that read once. Keep missing counts unknown. The
[PIN status reader](../adapters/safenet/pin.go) can fall back to an empty
VERIFY if metadata is unavailable or lacks `9B`. The
[command builder](../piv/commands.go) accepts 1–8 bytes per secret and
right-pads each independently with `FF` to eight bytes. The card's minimum
length, character rules and interpretation of descriptor `91` remain
**unverified**.

```text
> 00 20 00 <ref>                              empty VERIFY for status
> 00 20 00 80 08 <PIN field>                  VERIFY for signing
> 00 24 00 <ref> 10 <old field> <new field>   CHANGE REFERENCE DATA
> 00 2C 00 80 10 <PUK field> <new PIN field>  RESET RETRY COUNTER
```

**Observed.** Incorrect PIN presentations returned `63C4` through `63C0`.
Unblock with the correct PUK restored 5/5 and the new PIN verified.
A wrong PUK during CHANGE returned `63C4`. A correct change restored 5/5.
These [credential checks](safenet-fusion.md#reset-and-credential-hardware-checks)
do not establish a universal retry limit.

### Management authentication

**Observed.** The tested privileged operations used AES-128 (`08`) and
reference `9B` on the PIV channel. The vendor import and deletion exchanges
used MGM without a user PIN. The client encrypts the returned 16-byte
challenge as one AES block with the management key.

```text
> 00 87 08 9B 04 7C 02 81 00 00
< 7C 12 81 10 <challenge> 90 00
> 00 87 08 9B 14 7C 12 82 10 <encrypted challenge> 00
< 90 00
```

Only the second success completes authentication. A direct `6985` at this
step with an incorrect answer coincided with a drop from 16/16 to 15/16.
Correct authentication restored 16/16. A later malformed authentication
in the vendor captures returned `6A80` **after** successful writes.

**Host policy.** [Rotation](../adapters/safenet/metadata.go) authenticates
the current key, writes `7F 4A 15 80 01 08 90 10 <16 new key bytes>` to
`FF840B` via PUT DATA, then authenticates the new key. Enforce exactly
16 bytes before sending. A [reported malformed update](safenet-fusion.md#management-key-retry-status-and-rotation)
left both keys unusable. A failed verification leaves the outcome uncertain.
Do not probe credentials repeatedly.

## Component encoding

**Observed wire format.** Send one PUT DATA per field to the slot's
`FF90xx` address. Repeat the algorithm in every component. Use `7F49` for
parameters and public components and `7F48` for private components.
The component has no `53` wrapper. Field tags are local to the algorithm.

```text
> 00 DB 3F FF <Lc> 5C 03 <container> 7F49 { 80 01 <alg> <field> { <value> } } 00
> 00 DB 3F FF <Lc> 5C 03 <container> 7F48 { 80 01 <alg> <field> { <value> } } 00
```

Encode unsigned integers big-endian at the specified widths, zero-padding
on the left. BER lengths count encoded value bytes. For 128, 192, 256 and
384 bytes use `81 80`, `81 C0`, `82 01 00` and `82 01 80` respectively.
Encode all lengths **before** fragmenting the logical command.

**Host policy.** For a chained write, split the data including the initial
`5C` selector into chunks of at most 216 bytes. Send nonfinal frames with
`10 DB 3F FF <Lc> <chunk>` and the last with `00 DB 3F FF <Lc> <chunk> 00`.
Continue from the next byte without repeating the selector or TLV header.
Require `9000` at each intermediate step. **Observed** vendor PUT DATA
chains also included `Le=00` on intermediate frames. The SDK omits it.
The maximum size accepted by every reader is **unverified**.

### EC fields in transmission order

[Domain parameters](../internal/safenet_p256.go) use the standard named
curve values. Points are uncompressed `04 || X || Y`, each coordinate
32 bytes for P-256 or 48 for P-384. The first six writes are common to
generation and import. In particular, `87` precedes `86`.

| Template | Field | Value | P-256 (`11`) bytes | P-384 (`14`) bytes |
| --- | --- | --- | ---: | ---: |
| `7F49` | `81` | Field prime p | 32 | 48 |
| `7F49` | `82` | Curve coefficient a = p − 3 | 32 | 48 |
| `7F49` | `83` | Curve coefficient b | 32 | 48 |
| `7F49` | `84` | Base point G | 65 | 97 |
| `7F49` | `85` | Subgroup order n | 32 | 48 |
| `7F49` | `87` | Cofactor `00 01` | 2 | 2 |
| `7F49` | `86` | Public point Q, import only | 65 | 97 |
| `7F48` | `90` | Private scalar d, import only | 32 | 48 |

```text
> 00 DB 3F FF 3D 5C 03 FF 90 0D 7F 49 35 80 01 14 81 30 <48 bytes> 00
> 00 DB 3F FF 0F 5C 03 FF 90 0D 7F 49 07 80 01 14 87 02 00 01 00
```

These are the first and sixth P-384 parameter commands for `9D`.

## Generation

**Host policy.** [Managed generation](../adapters/safenet/keys.go) targets
primary slots. On readers identified as SafeNet Fusion, the SDK refuses
RSA-1024 (`06`) before management authentication, public-object clears, or
GENERATE. Use P-256 or P-384 for generation. Set `adapters.WithReaderName` on
SDK sessions to apply this policy. Unnamed and unrecognized reader names use
the adapter-wide algorithm check. Keep the following sequence together for
allowed requests.

1. Authenticate MGM, select admin, read `DF30` and the container metadata.
2. For EC, load the six domain parameters in the order above.
3. Clear the mirror, then the standard public object with `53 00` at each.
   A later failure can leave the previous certificate inaccessible.
4. Send GENERATE ASYMMETRIC KEY PAIR. Decode the returned public template.
5. Write the [public object](#public-key-objects) to the mirror. Read back
   `8A=05`, `80=<alg>`, `9D=55` and compare the mirror byte for byte.

```text
> 00 47 00 <slot> 05 AC 03 80 01 <alg> 00
< 7F 49 43 86 41 04 <X and Y, 64 bytes> 90 00    P-256
< 7F 49 63 86 61 04 <X and Y, 96 bytes> 90 00    P-384
```

**Observed.** Both EC sizes worked in `9A`, `9D` and `9E`. Earlier P-256
workflows also exercised `9C`. Omitting P-384 parameters in `9A` produced
`6A80` and [partial metadata](#container-metadata).
Before the host restriction, one Fusion with admin `v4.00` returned `6A80`
to RSA-1024 GENERATE in an empty `9A` after the host sent both public-object
clears. The tested RSA-2048 (`07`) request in `9A` lost its reply. See the
[managed sequence fixture](../adapters/safenet/testdata/managed_generate_key_ecc_p256_9a_apdu_trace.txt)
and [P-384 and RSA transport changes](https://github.com/PeculiarVentures/piv-go/pull/78).

### RSA-2048 in slot 9D

**Observed.** Two [separate attempts outside the checker](safenet-fusion.md#hardware-qualification-matrix)
used different GENERATE templates. The SafeNet PKCS#11 module included the
public exponent 65537 in tag `81`. The CLI sent only the algorithm in `80`.

```text
> 00 47 00 9D 0A AC 08 80 01 07 81 03 01 00 01 00   SafeNet PKCS#11
< no APDU response (SCardTransmit 0x80100016 after 5.006 s)
> 00 47 00 9D 05 AC 03 80 01 07 00                  piv key generate
< no APDU response
```

The PC/SC error is a transport result. Neither attempt returned a card
status word or a public key. The CLI subsequently reported a generated
RSA-2048 key with no stored public key. The saved `9D` inventories were
taken after cleanup. **Unverified** whether either request created a
usable key or why the responses were lost. Treat the outcome as
[uncertain](#status-and-recovery) even when the exponent is explicit.

## Private key import

**Host policy.** The [managed importer](../adapters/safenet/import.go)
requires a Fusion reader, default PIN and touch policies and AES-128 MGM.
Validate and [encode the key](../adapters/safenet/import_key.go) before
writing. Within the transaction, select admin, verify `DF30`, authenticate
MGM once and check all three addresses. Require matching empty metadata
and both public objects empty. Stop on missing evidence.

1. For EC, send all eight [EC fields](#ec-fields-in-transmission-order)
   in order. For RSA, send the seven fields below.
2. Publish the public key with a separate PUT DATA to the mirror.
3. Read the container again. Require `83=<slot>`, `8A=05`, `80=<alg>`,
   `9D=AA`. Read the mirror and compare the complete bytes to the write.
   A fresh signature verified against the input public key tests possession.

**Observed.** The [vendor exchanges](https://github.com/PeculiarVentures/piv-go/issues/69)
in `9D` used two MGM authentications before writing. The managed sequence
worked with all four algorithms in 23 slots. Import into occupied `9C`
was skipped. **Unverified** when each component becomes persistent, whether
order variations work, and what survives an interruption. Never resume at
the next component based only on success of the previous frame.

### RSA fields in transmission order

The SDK uses two-prime RSA with exponent 65537. Field meanings below follow
the verified SDK encoding. Private components use half the modulus width.

| Template | Field | Value | RSA-2048 (`07`) bytes | RSA-3072 (`05`) bytes |
| --- | --- | --- | ---: | ---: |
| `7F48` | `92` | p | 128 | 192 |
| `7F48` | `93` | q | 128 | 192 |
| `7F48` | `94` | CRT coefficient q⁻¹ mod p | 128 | 192 |
| `7F48` | `95` | dP = d mod (p − 1) | 128 | 192 |
| `7F48` | `96` | dQ = d mod (q − 1) | 128 | 192 |
| `7F49` | `81` | Modulus N | 256 | 384 |
| `7F49` | `82` | Public exponent `01 00 01` | 3 | 3 |

```text
> 00 DB 3F FF 8F 5C 03 FF 90 0D 7F 48 81 86 80 01 07 92 81 80 <128 bytes> 00
> 00 DB 3F FF CF 5C 03 FF 90 0D 7F 48 81 C6 80 01 05 92 81 C0 <192 bytes> 00
```

These are alternative first commands. For the modulus, the logical
component starts with `7F 49 82 01 07 80 01 07 81 82 01 00` or
`7F 49 82 01 87 80 01 05 81 82 01 80` after the selector. The complete
PUT DATA payload splits into 216 + 57 or 216 + 185 bytes respectively.
The exponent follows in a separate command with `Lc=10` hex.

**Observed.** A vendor RSA-4096 (`30`) attempt in `9D` returned `6A80`
on the last fragment of the first private component. This result covers
that encoding and request only.

## Public key objects

The mirror stores the complete public key in one `53` object. The same
format can be read through a standard address. Unlike component writes,
this `7F49` contains the public fields together, without an algorithm prefix.

```text
EC    53 { 7F49 { 86 { 04 <X> <Y> } } 71 01 00 FE 00 }
RSA   53 { 7F49 { 81 { <N> } 82 03 01 00 01 } 71 01 00 FE 00 }
```

| Key | Canonical prefix through first field length | Object bytes | PUT DATA frame sizes including selector |
| --- | --- | ---: | --- |
| P-256 | `53 4B 7F 49 43 86 41` | 77 | 82 |
| P-384 | `53 6B 7F 49 63 86 61` | 109 | 114 |
| RSA-2048 | `53 82 01 13 7F 49 82 01 09 81 82 01 00` | 279 | 216 + 68 |
| RSA-3072 | `53 82 01 93 7F 49 82 01 89 81 82 01 80` | 407 | 216 + 196 |

**Observed vendor variation.** In `FFF30B`, the nested RSA `7F49` length
was two bytes short, `82 01 07` or `82 01 87`. Outer lengths, modulus,
exponent and trailer were intact. The first 256 read bytes ended with
`6117` or `6197`, followed by 23 or 151 bytes from GET RESPONSE.
The reassembled objects matched the writes including the short length.

**Host policy.** Emit canonical BER. Only the Fusion adapter's
[mapped public-object reader](../adapters/safenet/public_objects.go)
accepts the [specific short forms](https://github.com/PeculiarVentures/piv-go/issues/67).
It corrects a copy for parsing and retains original bytes for comparison.
Keep general BER decoding strict. This exception does not apply to the
separately encoded modulus component.

## Signatures

**Observed.** Managed checks verified the PIN and obtained signatures
using GENERAL AUTHENTICATE on channel 0. The request puts the empty response
field first. The card returns the result in `82`. Verify it with the
expected public key. The tested flows do not determine PIN reuse or all
per-slot access rules.

```text
> 00 87 <alg> <slot> <Lc> 7C { 82 00 81 { <challenge> } } 00
< 7C { 82 { <signature> } } 90 00
```

**Host policy.** For ECDSA, send a digest (32 bytes for the exercised
P-256 request, 48 for P-384) and handle a variable-length DER signature.
For RSA, [Client.SignRSA](../piv/rsa.go) with `RSAPKCS1v15DigestOptions`
constructs the modulus-width block `00 01 FF … FF 00 <DigestInfo>` on
the host. The signature occupies the modulus width. **Observed** RSA-2048
requests split into 216 + 50 bytes. The final fragment returned `6108`
with 256 bytes of data. GET RESPONSE with Le `08` completed the reply.

### RSA-3072 in slot 83

**Observed.** An extended request with 394 data bytes received no reply
on the tested T=1 setup. The [extended command encoder](../iso7816/apdu.go)
and recorded lengths (Lc 394, Le 256) give this reconstruction.

```text
> 00 87 05 83 00 01 8A <394 data bytes> 01 00
< no response
```

[Short chaining](safenet-fusion.md#rsa-private-operation-transport) worked.
The same 10 template bytes and 384-byte challenge fit two frames of
216 + 178 bytes. The first omits Le, the second has Le `00` and the
subsequent GET RESPONSE requests the remaining `88` hex bytes.

```text
> 10 87 05 83 D8 7C 82 01 86 82 00 81 82 01 80 <first 206 challenge bytes>
< 90 00
> 00 87 05 83 B2 <remaining 178 challenge bytes> 00
< 7C 82 01 84 82 82 01 80 <first 248 signature bytes> 61 88
> 00 C0 00 00 88
< <remaining 136 signature bytes> 90 00
```

The SDK enables short RSA chaining for Fusion sessions. Direct callers
can use `Client.WithRSACommandChaining`. The cause of the extended-command
failure remains **unverified**.

### Other private key operations

**Unverified.** The available signing traces do not establish support
for ECDH key agreement or RSA decryption, including in key management
slot `9D`. Their request formats and access rules need separate evidence.

## Certificate replacement and removal

**Host policy.** Read both public views before authenticating MGM. Compare
the certificate's public key to the available key evidence. Reject conflicts
and avoid rewriting identical DER. A matching certificate can establish
consistency with a public key. Verify a fresh signature to prove possession.

```text
Install or renew   53 { 70 { <DER certificate> } 71 01 00 FE 00 }
Recover a key      53 { 7F49 { <public fields> } 82 19 <marker> <alg> 71 01 00 FE 00 }
```

- **Install or renew.** When both views expose matching key templates,
  the SDK checks the [Fusion label](#selection-and-identity) before a
  write could replace the only template. This guard covers independent
  templates in [primary slots](../adapters/safenet/certificates.go) and
  also covers recovered templates in [retired slots](../adapters/safenet/retired_certificates.go).
  Preserve a separate template in the mirror where possible. Write the
  certificate to the standard address and verify the resulting views.
- **Remove only the certificate.** Retain an independent template if
  present. When both addresses expose only the certificate, recover its
  public key and write the recovered template through the mirror. The
  [SDK marker](../piv/public_key.go) is the 24 ASCII bytes
  `piv-go:public-key:cert:1` followed by the algorithm byte within tag
  `82`. This records certificate provenance. If the standard object still
  holds the certificate after the key is preserved in an independent
  mirror, clear the standard address with `53 00`. Skip that clear when
  the mirror write already replaced the certificate in both views.
  Confirm certificate absence and key equality. **Leave the component
  container untouched.**

**Observed.** In `83` with RSA-3072, both views exposed a 407-byte key
template, then a 1,002-byte object after installation and renewal through
`5FC10E`, then a 434-byte recovered template after removal through
`FFF327`. The respective certificate and recovery PUT DATA payloads
split into 4 × 216 + 143 and 216 + 216 + 7 bytes. A fresh signature
verified after removal. The [P-256 case in `9C`](safenet-fusion.md#certificate-lifecycle-on-the-tested-device)
also preserved the key while changing the template from 77 to 104 bytes.

**Unverified** whether every provisioned pair behaves this way. An
[interrupted renewal](safenet-fusion.md#interrupted-renewal-with-independent-certificate-copies)
can leave different certificates for the same key on independent objects.
Preserve both reads and compare keys before deciding how to recover.

## Single-slot clear

**Destructive.** This removes the key and any certificate in one slot.
The [SDK deletion path](../adapters/safenet/deletion.go) serves both
DeleteKey and ResetSlot. A token-wide reset affects other slots and
credentials too.

**Observed vendor sequence** after MGM authentication, identical for
all four imported algorithms in `9D`. Each command returned `9000`.

```text
> 00 DB 3F FF 08 5C 03 FF 90 0D 7F 48 00 00   clear private components
> 00 DB 3F FF 08 5C 03 FF 90 0D 7F 49 00 00   clear public components and parameters
> 00 DB 3F FF 07 5C 03 FF F3 0B 53 00 00      clear public mirror
```

**Host policy.** The SDK first inspects the public objects. Retired slots
also require verified admin version and recognized container metadata
before mutation. Primary slots lack that additional metadata precondition.

1. Authenticate MGM. Clear populated public objects with `53 00`, standard
   first and mirror second. A shared view may already be empty on the
   second clear. Apply the readback rule below.
2. Write `7F48 00`, then `7F49 00` to the mapped container. Require
   success for **both** commands.
3. Verify matching `83`, `8A=03`, `80=FF`, `9D=00` and two empty public
   views. The hardware checks also reopened the connection and inspected
   neighbors. Physical erasure inside the token remains **unverified**.

## Status and recovery

Interpret each response against the command and frame that produced it.
A direct response comes from the original command. Keep its status separate
from any continuation. See [ISO status definitions](../iso7816/status.go)
and [Fusion readback handling](safenet-fusion.md#handling-an-already-empty-public-object).

| Context | Interpretation or host action |
| --- | --- |
| `9000` | This frame succeeded. Complete the sequence and verify the resulting state. A complete public object `53 00` is empty. |
| `61xx` | More data. For these channel 0 reads send `00 C0 00 00 xx`, with `00` meaning 256. Append each body until final success. |
| Direct empty-body `6A80` or `6A82` on mapped public GET DATA | **Observed** empty Fusion public reads commonly returned `6A80`. **Host policy** accepts either status and direct `6A88` for the selected slot's import and deletion checks. Apply this only to qualified addresses. |
| `6A80` elsewhere | Wrong data. It can signal a rejected component, GENERATE or authentication request. It gives no general evidence of absence. |
| Direct `6A80`, `6A82` or `6A88` on public cleanup PUT DATA `53 00` | Read the same object immediately. Proceed only on verified absence or complete `53 00`. This rule excludes component clears. |
| Missing metadata, failed GET RESPONSE (even `6A80` or `6A82`), incomplete or unverified read | State unknown. Discard partial results as evidence of absence. |
| `63Cx`, `6983` on PIN operations | Interpret the low nibble as remaining retries for `63Cx`. `6983` means blocked. Avoid a further presentation. |
| `6982`, `6985`, `6A86` | Security status unsatisfied, conditions of use unsatisfied, or incorrect P1/P2 respectively. Check the phase, selection and counters. None independently proves an empty slot or a wrong credential. |
| No response, interrupted chain or failed verification after a write | The change may have taken effect. Prior successful writes can survive a later rejection. Never replay a mutation automatically. |

After an uncertain operation, reconnect to the same token. Read the
[container and both public views](safenet-fusion.md#single-slot-recovery)
before attempting another change. Check counters separately after uncertain
authentication. Preserve the operation stage and status, omit sensitive
payloads and stop on contradictory evidence. An empty public view cannot
recover a lost generated public key or justify overwriting the container.
