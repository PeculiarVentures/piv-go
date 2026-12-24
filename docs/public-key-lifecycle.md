# Managed slot public keys

Use the YubiKey and SafeNet adapters for managed key generation, import and
certificate operations. The low-level `piv.Client` methods remain raw command
primitives; they do not perform the adapter lifecycle or select vendor storage.

## Data model and interoperability

Appendix A of SP 800-73-5 Part 1 defines the ordinary certificate object fields
`70` (certificate), `71` (CertInfo), and `FE` (error detection code) in tables
11 and 16–18. Tables 21–40 retain optional `72` (MSCUID) for historic
retired key-management certificates. [NIST SP 800-73-5 Part 1, Appendix A](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt1-5.pdf)

[Part 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf),
section 3.3.2, table 12, defines `7F49` as the public-key response template for GENERATE
ASYMMETRIC KEY PAIR. It is not an extra certificate-object field. Neither part
assigns a general standalone managed-public-key object.

Installed certificates use `53 { 70 <DER> 71 01 00 FE 00 }`. No public template
is added to them. Certificate removal clears that object after preserving the
public component elsewhere, except for the explicit legacy convention below.
Reads tolerate legacy MSCUID fields and existing legacy templates. CertInfo `00` is
uncompressed; `01` uses standard GZIP. Managed adapters decode GZIP with a 64 KiB maximum
output size before X.509 parsing and return DER for certificate export. Corrupt
streams, oversized output and reserved CertInfo encodings remain errors. Inspection
retains original tag-70 bytes in `CertRaw`, independently of decoded `CertDER`.
The low-level `ParseCertificateObject` and `Client.GetCertificate` retain their
raw-payload contract; `ParseCertificateObjectDER` explicitly requests decoding.

| Device path | Standalone public representation | Qualification and limitations |
| --- | --- | --- |
| YubiKey requiring standalone public storage | `5FFF00 OR slot`, e.g. `5FFF9C`; `53 { 80 01 <algorithm> 81 <piv-go:public-key:1> 7F49 <template> }` | Version-marked piv-go convention in Yubico's documented undefined-object namespace; not a NIST assignment. Read before writing; only missing/empty objects or recognized managed records may be changed. |
| YubiKey with authoritative native public metadata | Native GET METADATA | Preferred without allocating a duplicate standalone record. The new metadata public key is checked after generation/import; an existing owned copy is invalidated during replacement. |
| Identified NEO/4 applet rejecting undefined objects | Legacy `7F49`-only public object in the slot certificate location | Explicit nonstandard compatibility convention. Only `6A82`/`6A80` rejection plus PIV GET VERSION `1.x`, `3.x` or `4.x` enables it. Managed import refuses to replace the template if the applet cannot preserve it separately. Removal of a historically installed certificate can still recover its key into the shared object. Middleware may reject a template-only certificate location. |
| SafeNet Fusion primary slots | Existing vendor `FFF305`, `FFF30A`, `FFF30B`, `FFF301` mirrors | Generated and imported keys use the mirror encoding (`53 { 7F49 … 71 01 00 FE 00 }`). Certificate-derived templates add the recovery marker in the same object. Standard certificate objects hold certificates or are empty. |
| SafeNet Fusion retired key management slots | `FFF30E`, `FFF327`, then `FFF310`–`FFF321` | Import uses the same canonical template. Managed certificate removal preserves a readable public key. Physical testing covered all 20 retired slots for managed key import and an RSA-3072 certificate lifecycle in `83`. [Qualification matrix](safenet-fusion.md#hardware-qualification-matrix) |

[Yubico documents undefined DataTags](https://docs.yubico.com/yesdk/users-manual/application-piv/piv-objects.html)
and their approximate 3,052-byte per-object capacity. The supported public-key
encodings fit that bound, including ML-DSA-87. These per-slot identifiers are a
shared application namespace, not an exclusive reservation. The adapter inspects
existing content before any destructive operation and refuses to overwrite foreign
or malformed records. It never repurposes Admin Data, attestation, Microsoft
objects, biometrics or another slot's objects. A successful empty PUT is only a
runtime capability probe; it does not establish full-object durability after
reconnect or middleware interoperability. Writes can still fail because of device
capacity or firmware, and hardware qualification remains necessary.

## Resolution and inspection

`adapters/slots.DescribeSlot` reads each physical object once. Composite adapter
reads, including SafeNet certificate fallback, hold one card transaction.
Direct SDK reads use the current applet selection. Select PIV before issuing
commands, or run them under a selected `Session.WithTransactionContext` scope.
YubiKey native metadata is read first and stored templates take precedence over
certificate-derived keys. The resolver checks every known algorithm constraint,
including metadata without a public key and multiple copies with identical raw
bytes. Native metadata can report an empty physical slot while old public copies
remain. SafeNet `6A80` normalization is limited to its known public object
identifiers. Algorithm-only objects are malformed. Missing objects and
recognized empty encodings remain valid absence states.

`SlotDescription` separates these observations:

- `KeyState`, `KeyPresent`, `KeyUnknownReason`: physical private-key observation.
  A stored template or certificate cannot establish private-key presence or
  absence. Without authoritative metadata this stays `unknown`/`unobservable`.
- `ManagedKeyState`: logical evidence from a persisted public template or native public-key
  metadata. `present` means a managed public record exists, `absent` means empty/missing public
  storage, `unknown` includes certificate-only evidence, and `error` means the
  available storage could not be interpreted. It is not proof of key possession.
- `PublicKey`, `PublicKeySource`: chosen public material and its provenance
  (`metadata`, `stored_template`, or `certificate`). Native metadata wins even
  when another copy disagrees; stale material is withheld when metadata proves
  physical absence.
- `PublicKeyRecovered`: the selected stored template was recovered from a
  certificate. It remains useful for public-key reads. Without stronger evidence,
  a matching import may use this stored representation when it can be retained.
  Previously stored templates without a recovery marker retain their meaning.
- `PublicKeyError`: malformed objects, contradictions, authorization failures or
  transport errors, retained even if native metadata provides a key.
- `PublicKeyConsistent`: native metadata confirmed the selected key without a
  public-object error. Matching public copies without metadata remain unverified.
- `CertState`, `CertDER`, `CertRaw`, `CertError`: independent certificate observation;
  decoded DER and the original tag-70 payload are distinct.
- `CertSource`: standard certificate object, vendor mirror, or attestation object.
  Mirror-only compatibility data does not establish standard-object availability.
- `Slot`: the reference inspected to produce the description.

`ReadPublicKey` keeps its existing return type and refuses conflicting or
unreadable evidence. `errors.Is` distinguishes `piv.ErrPublicKeyNotFound`,
`piv.ErrMalformedPublicObject` and `piv.ErrPublicKeyConflict`. Underlying transport
and ISO status errors remain wrapped. An empty native slot with no public remnants
returns not-found; stale templates/certificates accompanying native absence are
reported as a conflict. Attestation slot F9 uses its vendor metadata/certificate
path rather than a nonexistent standard slot mapping.

The CLI JSON exposes `key_state`, `managed_key_state`, `public_key_source`,
`public_key_recovered`, `public_key_error` and `public_key_consistent`.
Conflicts use `public-key-conflict` (exit 6), malformed
objects `invalid-public-object` (exit 7), and partial mutations `partial-failure`
(exit 7); authorization and transport failures keep their normal mappings.

## Mutation and migration

Generation/import validates the slot, algorithm, policy and import material,
including known device/firmware restrictions, before any card mutation. Unknown
or preview firmware may require a command probe; a failed probe after public
cleanup is explicitly a partial operation. Model-specific FIPS restrictions use
read-only vendor device information. That identity check switches applets and
requires a plaintext session. YubiKey 4 firmware from 4.2.0 through 4.3.4
rejects RSA generation during preflight. Supported RSA import and ECC are
available through their ordinary checks. Generation and import of RSA-3072,
RSA-4096, Ed25519 and X25519 use the 5.7.0 minimum from YubiKey Manager and the
PIV Tool release notes. The Technical Manual describes generation and import
commands under 5.7.4. Preview applets may report version `0.0.1` and rely on the
card command. The preflight check is independent of physical qualification.
[YubiKey Manager](https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py)
[PIV Tool release notes](https://developers.yubico.com/yubico-piv-tool/Release_Notes.html)
[Technical Manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html)

Managed replacement invalidates
previous public copies and certificates before replacing the private key, then
stores the new public component. A failed or lost key command therefore cannot
leave the previous certificate or template advertised as belonging to the
replacement. Native metadata remains authoritative. SafeNet Fusion import
requires empty private-key metadata and empty standard and mirror objects for
the selected slot before component writes.

ECDSA import, including the low-level `piv.Client.ImportKey` call, requires a
complete, self-consistent Go `*ecdsa.PrivateKey`. Callers constructing keys
manually must supply both public coordinates matching the private scalar.

Certificate installation validates the DER SubjectPublicKeyInfo and compares its
key type, parameters and public material with native metadata or a retained stored
public-key template. A matching historical template is evidence of a stored public
key. Proof of possession requires a cryptographic operation using the private key.
Certificate chain trust and revocation checks are separate.

On SafeNet eToken Fusion NFC PIV, the standard object and vendor mirror can expose
the same certificate and no separate template. In this case the adapter accepts
the installed certificate's public key for comparison. An identical DER import
is a no-op, a different DER with the same key is written once, and a different key
is rejected. This preserves the stored key association without verifying it
against the private key.

YubiKey uses native metadata or a stored template by default. An adapter copied
with `WithInstalledCertificateKeyFallback()` can also compare an incoming
certificate against the installed certificate's key if metadata and stored
public records, including recovered copies, supply no key. The comparison
confirms the stored key association. Proof of private-key possession requires a
separate cryptographic operation. A successful metadata read still constrains
the algorithm even when it omits the public key. The fallback can also apply
when the applet lacks metadata support or reports that standalone storage is
unavailable. Unexpected read failures and conflicting independent evidence still
stop import. With this fallback, identical DER is a no-op. A renewal with the
same key updates only the certificate object using management authentication.

Native confirmation of an empty slot refuses installation. Native YubiKey public
metadata permits a matching import to repair a stale certificate or a stale
provenance-marked recovery. Ordinary inspection continues to report stale public
copies.

Import also refuses a slot with no usable public key record, including when
the fallback is enabled. On applets without key metadata, [YubiKey deletion by
replacement](#yubikey-deletion-by-replacement) leaves a private key in the slot
without publishing its public key. A slot with no public key record is therefore
treated as possibly empty.

A historically installed certificate may be the only readable public source. Removal
preserves that material with a provenance marker before clearing the certificate.
On YubiKey standalone storage the marker is `piv-go:public-key:cert:1` in tag
`81`. On the legacy shared-object path and in SafeNet mirrors tag `82`
holds the marker followed by the algorithm byte. These objects use the field
order `7F49 82 71 FE`, with the error detection code last. When a confirmed Fusion
slot exposes the same certificate through both tags, removal replaces the
certificate with this template through the vendor tag and verifies the readback.
A recovered template is still writable evidence. If deletion reports a conflict
with a recovered record, restore consistent public-key evidence before retrying.

If SafeNet already has the same standard certificate and a matching key template
in the mirror, repeating installation is a no-op. When the mirror has a matching
template and a legacy certificate, a repeated import can finish stripping the
mirror certificate while retaining the template.
Deletion can clear an invalid DER or GZIP payload in a recognized container
when independent public-key evidence is available. Unreadable or unrecognized
objects still stop the operation.

Fusion inspection and deletion recognize the [vendor RSA template](safenet-fusion.md#rsa-public-templates-written-by-the-vendor-module)
with a two-byte discrepancy in the nested length on both primary and
retired slots. Only the parsing copy is corrected. Other malformed
templates still block cleanup.

SafeNet `DeleteKey` and `ResetSlot` share one deletion sequence for primary PIV
slots. Fusion also supports retired slots `82`–`95`. The adapter inspects
both public objects, authenticates once and clears the selected slot's
public storage, private component and generation public component. Empty
public objects alone cannot rule out a remaining private component. On
Fusion, success requires empty slot metadata and confirmation that both
public objects are empty. See [single-slot recovery](safenet-fusion.md#single-slot-recovery).

See [SafeNet Fusion read behavior](safenet-fusion.md#how-the-adapter-interprets-reads)
for the public-object tags that treat `6A80` as absence.

Certificate-only deletion preserves the applicable public-key source. If
YubiKey native metadata confirms a slot is empty, deletion can clear a readable
orphaned certificate and its certificate-derived standalone copy without
recovering or publishing the orphaned key. An unreadable or unrecognized public
object stops deletion before writes. Without authoritative native evidence,
matching public copies can miss an externally changed private key. Proving
possession requires an active cryptographic operation.

Managed key and certificate mutations run within a card transaction so that
ownership checks, private-key commands and public writes cannot interleave with
another client. `Session.WithTransactionContext` provides a context-aware scope;
its callback receives an isolated session using the scoped client. Nested managed
calls reuse the scope, while a retained scoped client cannot be used after it ends.

Use one PIV client per transport handle and use the callback's scoped client for
all commands in a transaction. Calling the root client from that callback waits
on its own transaction gate. For secure messaging, establish the channel inside
the scope using the scoped client's `OpenSecureMessaging` method so the resulting
client retains the same transaction lifetime. The historical raw secure-channel
constructor also preserves its established PIV selection when entering a managed
transaction, so it is not sent a prohibited SELECT.

Context cancellation bounds waiting for the client lock. Transport acquisition
is cancellable when the card implements the optional
`BeginContext(context.Context)` method. The legacy `Begin()` fallback can block
past the deadline. If it acquires the card after cancellation, the scope ends
without running the callback. An already-sent APDU follows the transport's
own cancellation behavior.

`errors.Is` identifies `adapters.ErrCertificateKeyMismatch`,
`adapters.ErrCertificateKeyUnavailable`, `adapters.ErrCertificateKeyUnsupported`,
`adapters.ErrCertificateKeyInconsistent`, `adapters.ErrCertificateKeyRead`,
`adapters.ErrInvalidCertificate`, and `adapters.ErrCertificateKeyStorageUnavailable`.
`adapters.ErrCertificateSlotEmpty` identifies native confirmation of an empty
slot and also matches `adapters.ErrCertificateKeyUnavailable`. Mismatch and
unavailable errors also match `piv.ErrPublicKeyConflict` and
`piv.ErrPublicKeyNotFound`, respectively. Inspection errors retain the underlying
transport error, card status, or malformed-object error. Use the checked adapters
for certificate installation. `piv.Client.PutCertificate` is an unchecked APDU
primitive and callers using it manage validation and storage themselves.

The optional `CertificateMutationAdapter` takes certificate DER for installation
and nil for removal. `CertificateChangeNeeded` previews the result with read
commands. `ApplyCertificateChange` independently inspects and validates the
current card state before performing any writes. The preview passes no state to
the final call. Both accept the scoped session, and the apply call authenticates
only when a write is needed. The YubiKey `KeyDeletionMutationAdapter` similarly
checks the physical slot in its mutation scope and reports a no-op when it is
confirmed empty and has no stale public copy. `SlotDescription` is available for
inspection and display.

The CLI gathers interactive confirmation and management credentials outside
the card transaction. It rechecks current state in a short final transaction.
Where the management algorithm needs on-card metadata, the adapter reads it
during authentication in that scope. YubiKey uses the legacy 3DES path for a
24-byte key when GET METADATA is unsupported. Malformed, authorization and
transport failures are reported.

Managed key generation and import in the CLI require a device adapter that
supports the operation. Explicit `--adapter standard` and automatic selection
for an unrecognized reader report an unsupported operation. Use the matching
vendor adapter for a supported device. SafeNet Fusion supports
[private-key import into empty primary and retired slots](safenet-fusion.md#managed-key-import).

The CLI validates supported certificate profiles, including ML-DSA, X25519
and ML-KEM, in the ordinary import flow. It accepts `--raw-cert` for compatibility.
Opaque raw payloads remain exportable through
the standard CLI when their storage container is readable. Explicit
`--adapter standard` has no qualified standalone public-key storage. A generic
import that would overwrite the only template is refused. An identical
certificate with a matching historical template in the same readable object can
return unchanged.

The CLI treats confirmed certificate absence as a no-op. Removing a present
certificate requires a lifecycle adapter or independently readable native public
metadata for a standard certificate object. Clearing that object also erases
any legacy template it contains.
`piv.Client.DeleteCertificate` remains the direct standard object operation.

No read migrates or overwrites card data. Existing `7F49`-only objects and SafeNet
mirror certificates remain readable. Certificate removal preserves the public key
in qualified storage when it needs to survive independently of the certificate.
Managed key replacement updates the corresponding public records.
`piv.Client.StoreGeneratedPublicKey` remains available for source compatibility,
but is deprecated because it writes that nonstandard convention.

Card writes are not atomic. `var partial *adapters.SlotMutationError; errors.As(err, &partial)` exposes
the operation, failed stage and `PrivateKeyMayHaveChanged`. The latter includes
lost command responses and generated keys whose persistence failed. Generation
can return the new public key alongside that error. Do not treat such an error
as success or blindly retry: public storage may already have been cleared, and
the private key may already have changed. Read back native metadata where possible
and explicitly repair/re-provision the selected slot. Public cleanup failures
are also partial operations even when no private-key command ran.

For a partial installation failure during the certificate write, YubiKey and
SafeNet set `SlotMutationError.Stage` to `adapters.StageWriteCertificate`.
`CertificateWriteAttempted` also covers failures during later verification or
cleanup after the write. Read back the slot to determine which certificate is
present.

If YubiKey metadata confirms that the private key is absent, repeating
`piv key delete` or `ApplyKeyDeletion` can finish public cleanup. With
management authentication, it clears a recognized slot certificate or legacy
template and any owned standalone record that remains. It skips MOVE KEY and
refuses unreadable, malformed and unrecognized objects. Once cleanup succeeds,
another deletion is a no-op.

The optional `adapters.KeyDeletionResultAdapter` reports a read-only strategy
through `PlanKeyDeletion` and a completed outcome through `DeleteKeyWithResult`
or `ApplyPlannedKeyDeletion`. The plan is bound to its slot. A public-only plan
requires continued confirmation that the private slot is empty, and a no-op
plan checks that both the private key and its public objects are still absent.
`adapters.SlotResetResultAdapter` exposes the same outcome for
SafeNet slot reset. The older `DeleteKey`, `ApplyKeyDeletion`, and `ResetSlot`
methods remain available. The `physical-deletion` outcome means the card
acknowledged its native or vendor removal command. It carries no claim about
media sanitization or whether a private key was present before the command.

### YubiKey deletion by replacement

YubiKey deletion tries `MOVE KEY` for a slot that needs private-key removal.
A successful command is followed by cleanup of recognized public records and
returns `physical-deletion`. A card response of `6D00` (instruction unsupported)
or `6E00` (class unsupported) permits a P-256 replacement with explicit
`--allow-replacement`. Other unsuccessful responses and transport failures stop
the operation. A lost `MOVE KEY` response is an uncertain private-key mutation.
When metadata already confirms private-key absence, the adapter only performs
any necessary public cleanup.

Use `--dry-run` to see the conditional strategy (`native-or-replacement`)
without authenticating. The library offers the same plan through
`PlanKeyDeletionWithOptions(..., adapters.KeyDeletionOptions{AllowReplacement: true})`.
Pass it directly to `ApplyPlannedKeyDeletion`. The transaction rechecks the
card serial number, slot and observable key and public-object state before
authenticating. The plan's recheck token binds these observations and the
authorization for replacement and is omitted from JSON. Serial lookup on old
applets can use OTP to read the serial number.

If the slot requires a fingerprint marker and its standalone storage is
unavailable, the plan reports that limit. The native `MOVE KEY` attempt remains
available, and a confirmed unsupported response stops before generation.
If `GET METADATA` succeeds but omits the slot public key, the plan is native-only.
The adapter keeps the slot recheck and refuses replacement before generation if
`MOVE KEY` is unsupported.

Replacement begins with on-card P-256 generation using default policies.
A definite generation rejection leaves the certificate and standalone records
intact. The adapter checks ownership of objects it may change, and the card
determines which user slots support generation.

On applets with key metadata, the adapter compares the generated public key
against fresh metadata, writes its fingerprint to the slot's standalone object
(`5FFF00 OR slot`), and verifies the marker before clearing the standard
certificate and public data. `logical-deletion` reports a matching replacement
and completed cleanup. A fresh plan with a matching marker resumes any
remaining public cleanup with the same key. If the public records are clear,
it returns `already-logically-deleted` without authenticating. Managed public
reads continue to use native metadata to distinguish a matching marker from an
externally provisioned key.

On applets without metadata, the adapter clears the certificate and any
recognized standalone record after generation. `key-replaced` reports
acknowledged generation with unobservable identity. A private key remains and
a fresh, explicitly authorized attempt can repeat the operation. Replacement
can also run when there are no readable public records, so it may populate an
empty slot. Earlier intent and acknowledgement markers are recognized as
managed records. A fresh plan can replace the key again and clear those
markers on metadata-less applets, or replace them with a verified fingerprint
on a metadata-capable applet.

A lost `GENERATE` response or failures after generation report
`SlotMutationError` with `PrivateKeyMayHaveChanged`. On applets without
metadata, a remaining certificate may still be accepted as a public key record
even if its private key was replaced. Treat the slot as unconfirmed until
deletion is completed under a fresh plan.

`piv.TransactionEndError` distinguishes failure to release a card transaction
from failure of its callback. It retains the callback and End causes for
`errors.Is`/`errors.As`, and `CallbackSucceeded` reports that the callback returned
success. A confirmed write followed by End failure must not be blindly repeated:
the CLI reports the confirmed change before its cleanup error. Read-only and
no-op callbacks do not imply that a mutation was performed.

## Key deletion qualification

Hardware entries describe behavior at the listed revisions. Earlier revisions
required a readable certificate key or public-key template on applets without
key metadata and used a standalone marker to block repeat replacement.

| Device and version | Strategy | Recorded evidence |
| --- | --- | --- |
| SafeNet Fusion, admin applet `v4.00`, slots `9A`, `9D`, `9E` and `82`–`95` | Managed SDK `DeleteKey` | Reopened card confirmed empty metadata and both public objects after each of 98 completed key workflows. Neighboring slots were checked. The planned `ResetSlot` case was skipped. [Hardware matrix](safenet-fusion.md#hardware-qualification-matrix) |
| SafeNet Fusion, modeled admin version v4.00, slot `9C` | Vendor slot reset and standard/mirror cleanup | Emulator verifies both public copies, private signing failure after reconnect, an unaffected slot, interrupted generation cleanup and retry. The unified hardware regression passed on `cb32910` for the tested Fusion card. |
| YubiKey 5.7+, modeled 5.7.4, slot `9C` | Native MOVE KEY | Emulator covers an unsupported slot-metadata command, an ambiguous metadata failure, native command failure and public cleanup after native deletion. |
| YubiKey 4, 4.2.8, slot `9E` | Opt-in replacement, `key-replaced` | Hardware on `352664e`. The old key no longer verified a signature after reconnect, the certificate was absent, and the acknowledged marker prevented a blind repeat. |
| YubiKey 5C NFC, 5.4.3, slot `9A` | Opt-in replacement, `logical-deletion` | Hardware on `352664e`. Native metadata confirmed the replacement, a repeat reported no change, and a later external key was visible and signed after reconnect. |
| YubiKey 5C NFC Enhanced PIN, 6.0.0.alpha.8, slot `9A` | Native MOVE KEY | Hardware on `352664e`. Signing after deletion returned `6A80`. A freshly generated control key signed the same digest and only the new key verified that signature. |
| YubiKey NEO, device 3.4.9, PIV applet 1.0.4, slot `9C` | Opt-in replacement, `key-replaced` | The hardware test on `c96048f` confirmed replacement after reconnect and refused a blind repeat. |
| YubiKey NEO, device 3.4.9, PIV applet 1.0.4, slot `9E` | Read-only replacement planning | A separate hardware SDK probe on `c96048f` refused a plan when neither public object was readable. |
| YubiKey 5, firmware 5.0–5.2 (modeled 5.2.7) | Opt-in replacement, `key-replaced` | Emulator only. The modeled 5.2.7 applet covers marker-free replacement and repeat deletion without native metadata. |
| YubiKey NEO, device 3.4.9, PIV applet 1.0.4, slot `9C` | Opt-in replacement, `key-replaced` | 2026-12-03, `7e07eda`. `TestYubiKeyDeletionByReplacement` passed in `acknowledged` mode. After reconnecting, the original public key failed to verify a signature and the certificate was absent. A fresh plan completed another replacement and returned `key-replaced`. |
| YubiKey 5C NFC, 5.4.3, slot `9E` | Opt-in replacement, `logical-deletion` | 2026-12-03, `7e07eda`. `TestYubiKeyDeletionByReplacement` passed in `metadata` mode. The certificate was absent after reconnecting, repeat deletion returned `already-logically-deleted`, and an externally generated test key was visible and verified a signature. |
| YubiKey 5C NFC Enhanced PIN, 6.0.0.alpha.8, slot `9E` | Native MOVE KEY, `physical-deletion` | 2026-12-03, `7e07eda`. A manual CLI run with `--allow-replacement` sent one `MOVE KEY` and zero `GENERATE` commands during deletion. After reconnecting, the key and certificate were absent. |

The hardware report in [PR #48](https://github.com/PeculiarVentures/piv-go/pull/48)
records the three `7e07eda` runs and the final state of the test slots.

The opt-in YubiKey hardware regression uses an explicitly selected disposable
user slot. Set `PIV_TEST_ALLOW_REPLACEMENT_DELETION=1`,
`PIV_TEST_REPLACEMENT_EVIDENCE=metadata` for applets exposing key metadata
(or `acknowledged` for metadata-less applets), and the explicit reader, serial,
model, device firmware, slot, management algorithm, management key and PIN
variables described below. Run
`go test -tags hardware ./integration -run '^TestYubiKeyDeletionByReplacement$' -count=1 -v`.
It checks that the old public key no longer verifies card signatures and,
where metadata is available, that a fresh external key is visible again.
The emulator also verifies native-only deletion when `GET METADATA` succeeds
without supplying the slot public key.
Emulator coverage includes all 24 user slot IDs on a modeled 5.4.3 applet.

On 2026-12-02, `TestYubiKeyDeletionByReplacement` passed in slot `9C` on
YubiKey NEO firmware 3.4.9, PIV applet 1.0.4 and OTP status 3.4.1 at
[`c96048f9fbd613249c1431bebedd08f6eaa8ca9c`](https://github.com/PeculiarVentures/piv-go/commit/c96048f9fbd613249c1431bebedd08f6eaa8ca9c).
PIV GET SERIAL returned `6D00`, and the OTP fallback verified the card's
serial and restored PIV. In slot `9C`, the one-shot replacement left a
private key whose signature no longer verified with the original public
key after reconnect. The certificate object returned `6A82`, the standalone
object retained the acknowledged marker, and a repeat plan refused further
replacement. PIN retries remained at three. The run completed without a PIV
application reset.

A separate read-only SDK probe at the same revision called
`PlanKeyDeletionWithOptions` for slot `9E`. GET METADATA returned `6D00`
and both public objects returned `6A82`. The plan was refused for lack of
public evidence, and both objects remained unchanged.

The opt-in SafeNet hardware regression uses a disposable Signature slot
(`9C`) on an explicitly identified Fusion card. It verifies signing before
deletion, failed signing after reconnect, blank standard and mirror objects,
unchanged Authentication slot public data, and safe repetition. Set
`PIV_TEST_ALLOW_SAFENET_SLOT_DELETION=1`, `PIV_TEST_ADAPTER=safenet`,
`PIV_TEST_SLOT=9c`, and the explicit reader, serial, model, device firmware,
management algorithm, management key and PIN variables described below. Run
`go test -tags hardware ./integration -run '^TestSafeNetSlotDeletion$' -count=1 -v`.
On 2026-12-01, the unified hardware regression passed in 12.94 seconds at
[`cb329104a3de2353e385156f04e8461c94bfd6cf`](https://github.com/PeculiarVentures/piv-go/commit/cb329104a3de2353e385156f04e8461c94bfd6cf)
using Go 1.25.0 on macOS arm64. The card firmware was reported as unknown.
This result qualifies that Fusion card and revision. Later repaired revisions
and YubiKey deletion require their own hardware results.

## Validation and hardware qualification

Stateful emulator tests cover reconnects, generation/replacement, YubiKey and Fusion import,
certificate installation/removal, certificate-only recovery, stale/conflicting
objects, missing/empty/malformed/read-error states, native-only persistence,
algorithm context, prevalidation and partial failures. New `managed_*` APDU
fixtures describe the new flows; historical capture fixtures are retained.

| Family/firmware | Emulator coverage | New lifecycle hardware qualification |
| --- | --- | --- |
| YubiKey NEO, PIV applet 1.0.4 / device 3.4.9 | No metadata, rejected undefined objects and legacy fallback | Standalone recovery and corrupt certificate cleanup rechecked for P-256 in slot `9C` on `7ee4c0f`. Legacy fallback tested on the emulator only. |
| YubiKey 4, PIV applet and device firmware 4.2.8 | No metadata and protected standalone storage | Standalone recovery and corrupt certificate cleanup rechecked for P-256 in slot `9C` on `7ee4c0f`. Legacy fallback tested on the emulator only. |
| YubiKey 5, modeled version 5.2.7 without metadata | Stored template and certificate fallback | Pending |
| YubiKey 5C NFC, PIV applet and device firmware 5.4.3 | Native metadata, stored-copy conflict checks | Stale certificate repair and corrupt certificate cleanup rechecked with native metadata for P-256 in slot `9C` on `7ee4c0f`. |
| YubiKey 5, modeled version 5.7.4 | P-256 lifecycle | Pending |
| YubiKey 5C NFC - Enhanced PIN, device firmware 6.0.0.alpha.8 / PIV applet 0.0.1 | Opaque/PQC encoding and capacity tests | P-256 lifecycle rechecked in slot `9C` on `7ee4c0f`. Private-key deletion and partial-deletion recovery were qualified on `4585e3a`. X25519 and ML-KEM import and certificate workflows, ML-DSA key generation and certificate workflows, and low-level ML-DSA import were exercised. Managed ML-DSA import remains pending. See the preview results below. |
| YubiKey 5 NFC (reported model), PQC beta firmware 6.0.0.beta.0 / raw PIV applet 0.0.1 | Opaque/PQC encoding and capacity tests | P-256 key and certificate import and preservation across rejected replacements verified in slot `9E` on `ed7cb17`. See the beta results below. |
| SafeNet eToken Fusion, firmware unrecorded | Known mirrors, migration retry, deletion and reset order, and standard certificate separation | [P-256 certificate lifecycle](safenet-fusion.md#certificate-lifecycle-on-the-tested-device) passed in slot `9C` on `df65413` with an existing key. The original certificate absence and signing key were verified after reconnect. |

### YubiKey NEO hardware result

On 2026-11-30, `TestPublicKeyLifecycle` passed twice over PC/SC on the
YubiKey NEO listed above, using revision `b6e71c1`. The test covered P-256
generation, replacement and import in slot `9C`, plus certificate installation
and removal. Fresh challenge signatures after reconnects verified against
the recovered public key. `yubico-piv-tool` 2.7.3 independently exported the
installed standard certificate with an exact DER match.

GET METADATA returned `6D00`. GET DATA successfully read the marked standalone
record at `5FFF9C`. A separate certificate-only test cleared that record and
recovered the public key from the certificate after reconnecting. Managed
certificate removal restored `5FFF9C` with the same key, and a fresh signature
verified after another reconnect. Key deletion returned the expected
unsupported-operation error, leaving both objects unchanged and the key usable.

### YubiKey 4 hardware result

On 2026-11-30, `TestPublicKeyLifecycle` passed over PC/SC on a YubiKey 4
with device firmware and PIV applet version `4.2.8`, using revision
`09df3a9`. In slot `9C`, the test verified P-256 key generation, replacement
and import, certificate installation and removal, and signatures after
reconnects. `yubico-piv-tool` 2.7.3 exported the installed standard certificate
with an exact DER match.

GET METADATA returned `6D00`. The card accepted the standalone record at
`5FFF9C`. A certificate-only test cleared that record, then verified a
signature against the key recovered from the certificate after reconnecting.
Managed certificate removal restored the same public key to `5FFF9C` and a
fresh signature verified after another reconnect. The adapter rejected
private-key deletion as unsupported, leaving both public objects unchanged.

### YubiKey 5C NFC hardware result

On 2026-11-30, `TestPublicKeyLifecycle` passed over PC/SC on a YubiKey 5C NFC
with device firmware and PIV applet version `5.4.3`, using revision
`3a27150`. In slot `9C`, the test covered P-256 key generation, replacement
and import, certificate installation and removal, and signatures after
reconnects. `yubico-piv-tool` 2.7.3 exported the standard certificate with
an exact DER match.

GET METADATA returned `9000` and supplied the public key that verified the
card's signature. GET DATA for `5FFF9C` returned `6A82` with native storage.
A matching marked copy remained consistent with metadata. A marked copy
with a different key triggered `ErrPublicKeyConflict` in `ReadPublicKey`
and in `SlotDescription.PublicKeyError`. Slot inspection retained the metadata
key as authoritative. After the matching copy was restored, managed
replacement cleared it and the new metadata key verified a fresh signature.
The installed certificate's public key also matched the metadata key.
The adapter rejected key deletion as unsupported on 5.4.3, leaving the
objects and metadata key unchanged and the key usable.

### YubiKey 5C NFC - Enhanced PIN preview hardware result

On 2026-11-30, `TestPublicKeyLifecycle` passed over PC/SC on the preview
YubiKey listed above, using revision `4585e3a`. PIV GET VERSION returned
`0.0.1`. The test covered P-256 key generation, replacement and import,
certificate installation and removal, and signatures after reconnects in
slot `9C`. `yubico-piv-tool` 2.7.3 independently exported the installed
standard certificate with an exact DER match.

`ApplyKeyDeletion` sent one MOVE KEY and cleared the standard object.
GET METADATA returned `6A88`, both public objects were absent, and a repeat
returned `changed=false` without sending MOVE KEY or PUT DATA.

To reproduce partial deletion, a separate probe installed a matching
certificate and marked standalone record for a fresh P-256 key. An
authenticated MOVE KEY returned `9000`. After reconnecting, GET METADATA
returned `6A88` and both public objects still returned `9000`.
`ApplyKeyDeletion` cleared the two recognized objects with one PUT DATA
each and sent zero MOVE KEY commands. After another reconnect, GET METADATA
returned `6A88` and both GET DATA requests returned `6A82`. Another retry
returned `changed=false` without writes.

### YubiKey hardware rechecks on `7ee4c0f`

On 2026-11-30, all four YubiKeys passed `TestPublicKeyLifecycle` over
PC/SC on revision `7ee4c0fcd38c01cf220a7acf9e49456ee2e63a6c`, which
includes the PC/SC changes from PR #33. Each run covered P-256 generation,
replacement and import in disposable slot `9C`, certificate installation
and removal, and fresh signatures after reconnecting. The test compared the
installed certificate's exact DER with an independent `yubico-piv-tool`
export. All four runs retained the existing PIV profile.

#### YubiKey NEO and YubiKey 4

GET METADATA returned `6D00` on both cards. Each card rejected a
mismatched certificate while the independent public record was available,
then removed a deliberately invalid DER payload while keeping the key usable.
After the test cleared the standalone record, importing a valid but mismatched
certificate left `5FFF9C` empty. Deleting that certificate produced a
certificate-derived record at `5FFF9C` that was readable after reconnecting.
Installing the correct certificate cleared the stale recovered record.
Deleting the correct certificate recovered the matching public key at
`5FFF9C` with its provenance marker. Fresh signatures after reconnects
continued to verify with the original private key's public component.
Legacy fallback coverage for these devices remains emulator-only.

#### YubiKey 5C NFC 5.4.3

Raw PIV generation replaced the private key while leaving the previous
certificate in the standard object. After reconnecting, slot inspection
reported the conflict and retained the new key from GET METADATA.
Reimporting the stale DER was rejected. Importing the certificate for the
new key succeeded and repeating that import was a no-op.

After a second raw key replacement, certificate deletion cleared both the
stale certificate and the stale, library-owned record at `5FFF9C`.
The adapter also removed deliberately invalid DER using the independent
metadata key. After reconnecting, both public objects were absent,
repeating certificate deletion was a no-op, and a fresh signature verified
with the current key.

#### YubiKey 6 Alpha

The Enhanced PIN preview ran firmware `6.0.0.alpha.8` with PIV applet
`0.0.1` and AES-192 management authentication. After the lifecycle test,
a fresh PC/SC connection found both the standard certificate and the
standalone public object absent. The P-256 key from GET METADATA verified
a fresh card signature. The MOVE KEY and partial-deletion recovery results
above apply to revision `4585e3a`.

### YubiKey post-quantum certificate and key qualification

The [PR #49 hardware runs](https://github.com/PeculiarVentures/piv-go/pull/49#yubikey-hardware-results)
used USB CCID on macOS and OpenSSL 3.6.3 as an independent verifier. The
Enhanced PIN preview reported device firmware `6.0.0.alpha.8` and PIV applet
`0.0.1`.

| Slot key | Physical results on the preview |
| --- | --- |
| X25519 | Card generation, OpenSSL PKCS #8 import, SPKI export, and ECDH secret comparison. Managed certificate install, repeat import, replacement, readback after reconnect, and removal. |
| ML-KEM-512/768/1024 | OpenSSL seed-bearing PKCS #8 import, SPKI export, managed certificate lifecycle, and matching OpenSSL encapsulation and card decapsulation secrets. |
| ML-DSA-44/65/87 | Managed generation, public-key and certificate handling, and OpenSSL signature verification. The low-level seed import succeeded for every variant, with public-key matching and independent signature verification. The managed import preflight rejected applet `0.0.1` before changing the slot. |

Uncompressed single-certificate writes were verified by byte-for-byte
readback. The certificate lengths below count DER bytes.

| Device and write path | Accepted | Rejected |
| --- | --- | --- |
| YubiKey 5C NFC, firmware and PIV `5.4.3`, slot `9D`, chained `PUT DATA` | 3,053 bytes | 3,054 bytes, card status `6700` |
| Same YubiKey 5C and slot, `ykman 5.9.2` | 3,037 bytes | 3,038 bytes, host-side APDU length check |
| YubiKey Enhanced PIN preview, slots `9D` and `9E`, first write to freshly reset PIV | 19,357 bytes | 19,358 bytes, card status `6700` |

[Yubico's size table](https://docs.yubico.com/yesdk/users-manual/application-piv/cert-size.html)
lists 3,052 bytes for the YubiKey 5 Series. The preview's 19,357-byte result
applies to the first write after PIV reset. In repeated write/delete cycles
with an empty target object, slot `9E` accepted 6,801 bytes and later returned
`6581` at 6,800 bytes. Slot `9D` accepted 6,014 bytes and later returned
`6581` at 6,013 bytes. A 7,441-byte certificate also passed as the first
write after reset. These results establish the trial conditions for each number.

In the original preview replacement comparison, replacing a 2,888-byte
ML-DSA-87 certificate with a 7,441-byte certificate in slot `9E` returned
`6581` and removed the previous certificate. Both `piv-go` and YubiKey
Manager 6.0.0-beta.0 reproduced the loss. The latter also failed with GZIP
enabled. OpenSSL verified that the same card key could still sign.

On 2026-12-08, a follow-up over USB PC/SC used a disposable P-256 key in
preview slot `9E`. A 19,000-byte DER replacement succeeded. After the
600-byte baseline was installed again, a 19,357-byte replacement returned
`6581`. The adapter reported the previous certificate restored and retained
the original error. A fresh PC/SC connection verified the original raw
object byte for byte and confirmed the slot public key was unchanged.
A final reconnect verified that the test key and certificate were removed.

#### YubiKey 6 PQC beta

The device reported YubiKey 5 NFC with firmware `6.0.0.beta.0`. Raw PIV
GET VERSION returned `0.0.1`, while YubiKey Manager displayed `6.0.0`.
After a PIV reset, `ed7cb17` imported a P-256 key and a matching 312-byte
DER certificate into slot `9E` over USB PC/SC. Certificate readback
matched byte for byte, and OpenSSL verified a signature made by the card.

Matching replacements of 14,355 and 19,355 DER bytes returned `6A84` on
the final `PUT DATA` APDU. A 25,355-byte replacement returned `6700`
during chaining. Readback after reconnect confirmed the original
certificate and public key. Those attempts qualify preservation at the
tested sizes and statuses. The `6581` recovery result above applies to
the alpha device.

Management `READ STORAGE INFO` reported 152 free object slots and 415
free pages with the key and certificate installed. After cleanup it
reported 154 free object slots and 418 free pages, and a reconnect
confirmed slot `9E` was empty. The shared-storage counters require
separate qualification before they can predict available bytes for a PIV
write. [PIV size preflight issue](https://github.com/PeculiarVentures/piv-go/issues/52)

### Running hardware qualification

Run the opt-in test once per exact model and firmware. Use `-count=1` to
force a fresh run against the device each time. The test replaces one
disposable P-256 signing-capable slot without resetting the card. After each
reconnect, it verifies a fresh challenge signature against the public key
recovered from the card. It also requires an independent reader to export the
installed standard certificate. For YubiKey this is `yubico-piv-tool`. Argument and reader preflight
run before mutation, and slot values are lowercase. SafeNet requires its own
explicitly qualified verifier rather than assuming Yubico-specific middleware
can select a Fusion applet:

```sh
PIV_TEST_ALLOW_KEY_REPLACEMENT=1 \
PIV_TEST_ADAPTER=yubikey \
PIV_TEST_READER='exact PC/SC reader name' \
PIV_TEST_SERIAL='decimal YubiKey serial' \
PIV_TEST_MODEL='exact ykman model' \
PIV_TEST_DEVICE_FIRMWARE='exact ykman firmware' \
PIV_TEST_SLOT=9c \
PIV_TEST_MANAGEMENT_ALGORITHM=03 \
PIV_TEST_PIN="$TEST_CARD_PIN" \
PIV_TEST_MANAGEMENT_KEY="$TEST_CARD_MANAGEMENT_KEY" \
go test -count=1 -tags hardware ./integration -run '^TestPublicKeyLifecycle$' -v
```

For SafeNet use `PIV_TEST_ADAPTER=safenet`, the hardware serial as hexadecimal,
and the actual management algorithm/key (normally AES-128, `08`). Its serial
is checked in the transaction before each mutation. The SafeNet run also
clears the test key's generated mirror with its certificate installed, then
removes the certificate and checks the recovered mirror's field order and
the original key's signature after reconnecting. Model and firmware labels
are recorded as supplied and must be independently inventoried. YubiKey inventory
uses reader-bound `ykman info` and verifies the expected serial in each mutation
transaction, including NEO through the PIV/OTP fallback and PIV restore. `PIV_TEST_PIV_TOOL` can select the YubiKey reader
executable; its reader selector uses libykpiv's exact `@<PC/SC name>` form.
SafeNet uses `PIV_TEST_SAFENET_VERIFIER`, an independently qualified
executable implementing `probe --reader <reader> --slot <lowercase-slot>` and
`read-certificate --reader <reader> --slot <lowercase-slot> --output <pem-file>`.
The probe must establish that the standard object is readable or definitively
absent before generation; it must not mutate the card. This executable is supplied
by the qualification environment and is not bundled or prequalified by piv-go.
Save device
identification, firmware, test output and middleware version with qualification
results before updating this table.
