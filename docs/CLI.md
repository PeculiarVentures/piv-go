# CLI Guide

The public binary is `piv`.

It is designed around token tasks rather than raw APDU sequences. The default flow is: discover a reader, inspect the token, perform a targeted operation, and only then drop into expert diagnostics if required.

## Top-level commands

- `devices` lists readers and whether a card appears PIV-ready.
- `info` shows a summary of the selected token.
- `slot` inspects slot state.
- `cert` exports, imports, or deletes slot certificates.
- `key` generates, exports, deletes, signs, attests, or challenges with slot keys.
- `pin`, `puk`, and `mgm` manage credentials.
- `setup` contains destructive initialization and reset flows.
- `doctor` runs safe environment and token readiness checks.
- `diag` contains expert diagnostics such as object reads, TLV decoding, and raw APDU sends.
- `config` stores CLI-layer defaults.
- `version` prints build information.
- `sim` lists models and creates, inspects, lists, restores, and deletes virtual cards.

## Global flags

- `--reader` selects a PC/SC reader by name.
- `--adapter` overrides adapter auto-detection.
- `--json` emits machine-readable JSON to stdout.
- `--non-interactive` disables prompts and interactive selection.
- `--timeout` sets the command timeout.
- `--trace` and `--trace-file` control diagnostic trace output.
- `--verbose` enables additional human-readable detail.
- `--color` controls color policy.
- `--sim-store` and `--sim-id` select a saved virtual card. Supply both flags.

When `--json` is enabled, stdout is reserved for JSON only. Human-facing notes, warnings, prompts, and trace output go to stderr.

During reader discovery and selection, a timeout can return control while a
native PC/SC call is still pending. The discovery or selection worker keeps
its handles until the call and any acquired transaction finish, then
disconnects the card before releasing its context. A reader-choice prompt
checks the deadline before and after reading input from the terminal.

## Common workflows

### Work with a virtual card

On macOS and Linux, choose a private directory outside your source checkout for
the local store. Use only synthetic credentials. Snapshots keep them in files
protected by local filesystem permissions.

```sh
piv sim models
piv sim models --json
piv sim create --store "$LAB" --id fusion-a --model safenet-fusion-4.00
piv sim create --store "$LAB" --id neo-b --model yubikey-neo-3.4.9
piv sim list --store "$LAB"
piv --sim-store "$LAB" --sim-id fusion-a devices
piv --sim-store "$LAB" --sim-id fusion-a pin status
piv --sim-store "$LAB" --sim-id fusion-a pin change
piv --sim-store "$LAB" --sim-id fusion-a pin verify
piv --sim-store "$LAB" --sim-id neo-b slot list
piv sim inspect --store "$LAB" --id fusion-a
piv sim restore --store "$LAB" --id fusion-a --confirm-id fusion-a
piv sim delete --store "$LAB" --id neo-b --confirm-id neo-b
```

On each virtual YubiKey model, `setup reset` runs the SDK's PIV factory reset.
It clears user keys, certificates and data objects and restores factory
credentials and retry limits. Confirm the destructive-operation prompt or use
`--yes`. The YubiKey 5 attestation CA survives the reset.

```sh
piv --sim-store "$LAB" --sim-id neo-b setup reset --dry-run
piv --sim-store "$LAB" --sim-id neo-b setup reset --yes
piv sim restore --store "$LAB" --id neo-b --confirm-id neo-b
```

`sim restore` recovers the card's saved initial credentials, retry limits and
seeded contents, including after a factory reset. Use `--adapter auto` or
`--adapter yubikey` for virtual YubiKey factory reset.

`piv sim models --json` shows the evidence for each model's behavior. Sources
are classified as `hardware` for physical observations, `derived` for
behaviors inferred from related measurements or documentation, and
`synthetic` for behavior supplied by the simulator. Fusion RSA-2048 generation
succeeds by default in the simulator. The three physical attempts recorded
in the qualification matrix lost their replies.

Creation uses synthetic factory credentials by default. With `--prompt`, a
terminal prompts for and confirms each synthetic credential with echo
disabled. When stdin is redirected, use `--prompt` and supply the PIN,
followed by the PUK and hexadecimal management key if the model requires
them, one value per line. See `hasPuk` and `managementKeyBytes` in
`piv sim models --json` for the selected model.

Use `--from` to set the initial contents of a card from a local JSON file.
This specification creates a card with a fixed serial number, a P-256 key
and synthetic certificate in slot `9c`, a hexadecimal CHUID object, and one
remaining PIN attempt. Omit a retry entry to use the model's initial counter.
Each included retry entry requires `left`. Keep credentials out of the file
and use `--prompt` to supply custom values.
For a certificate-only slot, set `certificate` to hexadecimal DER. The
available key names are `p256`, `p384`, `rsa1024`, `rsa2048`, `rsa3072`,
`rsa4096`, `ed25519`, and `x25519`. The model determines which algorithms
each slot accepts.

```json
{
  "model": "yubikey-5c-nfc-5.7.4",
  "serial": 12345678,
  "slots": {"9c": {"key": "p256", "syntheticCertificate": true}},
  "objects": {"5fc102": "5300"},
  "retries": {"pin": {"left": 1}}
}
```

```sh
piv sim create --store "$LAB" --id signing-lab --from card.json
```

For virtual YubiKey 5 cards, set `attestationAlgorithm` in the JSON
specification or pass `--attestation-algorithm` to `piv sim create`.
Choose `rsa2048` (the default), `p256`, `p384`, or `mldsa87`. The
flag overrides the value from `--from` when both are supplied.

```sh
piv sim create --store "$LAB" --id pq-attestation \
  --model yubikey-5c-nfc-5.7.4 --attestation-algorithm mldsa87
```

This build uses snapshot format version 3. Replace cards saved in version 1
or 2 with `piv sim create`, a new card ID, and the desired model or JSON
specification. [Migration from v0.10.0](emulator.md#migrate-from-v0100)

A virtual PIV command uses only the selected card, including when opening the
store fails. Physical reader and adapter defaults, inherited trace settings,
and credential environment variables are ignored in this mode. Use prompts or
the command's `--*-stdin` flags for credentials. Raw APDU commands and tracing
are disabled. Confirm a restore or deletion by typing the virtual card ID or
by passing `--confirm-id`.

If a save has an unknown outcome, the command reports `partial-failure`
(exit code 7). Check `piv sim list` and the saved revision in `piv sim inspect`
before repeating the operation.

To test a qualified YubiKey 4 credential refusal, use `yubikey-4-4.2.8` and
supply an incorrect synthetic current PIN when prompted. Read the remaining
attempts after the command and restore the initial state between test runs.

```sh
piv sim create --store "$LAB" --id yk4 --model yubikey-4-4.2.8
piv --sim-store "$LAB" --sim-id yk4 pin change
piv --sim-store "$LAB" --sim-id yk4 pin status
```

Use `yubikey-5c-nfc-5.7.4` for extended key generation,
slot metadata, native key deletion, and X25519 agreement. Enter the synthetic
management key when prompted. The SDK regression tests also exercise key
import in retired slot `95`.

```sh
piv sim create --store "$LAB" --id yk574 --model yubikey-5c-nfc-5.7.4
piv --sim-store "$LAB" --sim-id yk574 key generate 9a --alg rsa3072
piv --sim-store "$LAB" --sim-id yk574 key delete 9a
```

For legacy signing or key management with preconfigured test keys and
certificates, use `--from` with the `yubikey-neo-3.4.9` or `yubikey-4-4.2.8`
model and set the required slots. See the [PIV signing matrix](emulator.md#shared-cryptography-and-piv-signing).

### Work with a physical card

List readers and PIV readiness:

```sh
piv devices
```

Inspect one token:

```sh
piv info --reader "YubiKey 5C NFC"
piv slot show auth --reader "YubiKey 5C NFC"
```

`pin status`, `puk status`, `mgm status` and the `info` credential section
report retry state and any factory observation available from the card.
JSON uses `default_state` with `factory`, `changed` or `unknown`. An
unknown observation can include `default_reason` with `unsupported`,
`tag_missing`, `malformed`, `unreliable` or `unverifiable`. Providers
that supply no factory observation omit both fields. Management key status
includes `algorithm` as the numeric PIV algorithm ID when available.

YubiKey factory observations come from GET METADATA (`05=00` means changed,
`05=01` means factory). Use the PIN flag for automatic entry or policy only
when the model on the current connection is a known ordinary YubiKey. Either
PIN flag value is unverified on Bio and unidentified devices. Reading the
factory flag performs no extra model probe.

For example, an enrollment workflow can identify an ordinary YubiKey 5C NFC
from its device inventory on the current connection and use a reported
`factory` state to prompt for PIN setup. For a Bio or an unidentified device,
display the retry status and use a PIN supplied by the user when a later
operation requires authentication.

Export public artifacts:

```sh
piv cert export auth --reader "YubiKey 5C NFC" --out auth-cert.pem
piv key public auth --reader "YubiKey 5C NFC" --out auth-pub.pem
piv key attest 9c --reader "YubiKey 5C NFC" --out attest-9c.pem
piv cert export attestation --reader "YubiKey 5C NFC" --out attest-ca.pem
```

`key attest <slot>` exports the attestation certificate proving the slot key
was generated on a YubiKey (firmware 4.3.0+, slots 9A/9C/9D/9E).
`cert export attestation` (alias `f9`) reads the long-lived attestation
certificate from the YubiKey attestation object instead of a slot object.
The attestation slot (F9) is read-only: key and certificate mutation commands
reject it before touching the token to protect the factory attestation key.

Use credentialed operations safely:

```sh
piv pin verify --reader "YubiKey 5C NFC"
piv mgm rotate --reader "YubiKey 5C NFC" --new-alg aes128 --dry-run
piv setup reset --reader "YubiKey 5C NFC" --dry-run
```

PINs and PUKs retain leading and trailing spaces. The CLI removes one trailing
LF, CRLF, or CR from environment variables and lines read from stdin. If this
leaves the environment value empty, the CLI proceeds to the next configured
input source. For `pin verify`, the SDK accepts 1 to 8 bytes and the token
applies its own PIN rules.

For `piv key sign`, the CLI resolves best-effort key metadata before deciding
whether to call `VERIFY PIN`.

- If the slot policy is known to require PIN verification, the CLI performs `VERIFY` before signing.
- If the slot policy is known to allow signing without PIN, the CLI skips the extra `VERIFY` unless you explicitly supply a PIN source.
- If the policy is unknown, the CLI keeps the conservative behavior and still requires `VERIFY`.

On SafeNet Fusion, `key sign` and `key challenge` keep PIN verification and
all RSA command fragments in a single card transaction. If the card returns
the result but closing the transaction fails, the CLI still writes the
result and reports a warning on stderr or in the JSON `warnings` array.
The CLI does not repeat the private-key operation.

Run expert diagnostics:

```sh
piv doctor --reader "YubiKey 5C NFC" --with-select
piv diag tlv decode --in response.bin
piv diag object read chuid --reader "YubiKey 5C NFC"
```

## Destructive commands

Treat these commands as state-changing operations:

- `cert import`
- `cert delete`
- `key generate`
- `key import`
- `key delete`
- `mgm rotate`
- `setup init`
- `setup reset`
- `setup reset-slot`

`setup reset` follows the selected provider's reset procedure. For YubiKey
(including NEO), it blocks PIN and PUK before resetting the PIV application to
factory defaults. Bio MPE is rejected before credential blocking because it
requires device-wide reset. Read-only preflight checks both PIN and PUK metadata;
unexpected read errors stop before any credential-blocking attempts. A verified
PIN with an unknown retry count is probed rather than treated as blocked.
SafeNet uses its own reset procedure with the current
management key and PUK; it does not run the YubiKey credential-blocking flow.
`setup reset --dry-run` does not block credentials or reset either provider.
SafeNet `setup reset-slot` and `key delete` both clear the selected slot's
standard certificate object and SafeNet mirror, then reset its private key and
generation public object. YubiKey `key delete` tries `MOVE KEY` when a key
command is needed and can fall back to replacement with `--allow-replacement`.
A `partial-failure` identifies the failed stage and reports
whether the private key may have changed. If all writes finish and transaction
cleanup fails, the CLI reports that the operation completed before the cleanup
error.

On readers identified as SafeNet Fusion, `key generate --alg rsa1024` returns
`unsupported-capability` (exit code 4) before requesting the management key or
reading the hardware serial. This also applies to `--dry-run`. Use `--alg p256`
or `--alg p384` for generation.

For allowed generation requests on SafeNet Fusion, `key generate` reads the
hardware serial so the CLI can identify the same card if the generation
response is lost. If the serial is empty or unavailable, generation can
continue without automatic inspection.
For the vendor SELECT and serial read, only a direct, data-free `6A82`,
`6A88`, `6D00` or `6E00` indicates unavailability. The vendor SELECT also
accepts `6881` for an unsupported logical channel. A transport failure,
failed continuation or malformed serial response stops generation before
management authentication or writes.

After a lost or incomplete generation response, the CLI can reconnect to the
same reader within the command timeout. It checks that the serial matches
before reading the slot. If closing the original connection fails, the CLI
reports that it skipped inspection. It never repeats generation or management
authentication during this check. If the metadata shows a generated key of
the requested algorithm and both public objects are empty, the key may still
predate this attempt. Inspect the slot with `piv slot show` before another
mutation.

YubiKey slot policies: `key generate` and `key import` accept
`--pin-policy never|once|always` and `--touch-policy never|always|cached`
(default omits the policy tags, so the device applies its own defaults instead
of preserving the slot's previous policies).

### Management key rotation

`mgm rotate` validates the new key and `--new-alg` before showing a dry-run
plan or asking for confirmation. The key lengths are 16 bytes for `aes128`,
24 bytes for `aes192` and `3des`, and 32 bytes for `aes256`.

- SafeNet requires `--new-alg aes128` with a 16-byte new key. An existing
  3DES, AES-192, or AES-256 key can still authenticate if the token supports
  it. Use `--alg` to specify the current key's algorithm.
  [SafeNet retry status and raw write risks](safenet-fusion.md#management-key-retry-status-and-rotation).
- YubiKey requires firmware 5.4.2 or later for AES management keys. Use
  `--touch` to require touch confirmation for management operations on
  compatible models.
  [Yubico command documentation](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Piv.Commands.SetManagementKeyCommand.html)

`partial-failure` (exit code 7) means the write may have changed the card or
the CLI verified the new key and then failed to close the card transaction.
Check the management key status and confirm which credential is active before
retrying rotation.

## YubiKey 6 preview algorithms (pqc-v1)

`key generate` and `key import` accept `--alg` (case-insensitive):
`p256`, `p384` (`eccp256`, `eccp384` aliases), `rsa1024`, `rsa2048`,
`rsa3072`, `rsa4096`, `ed25519`, `x25519`, `mldsa44`, `mldsa65`, `mldsa87`
(preview), `mlkem512`, `mlkem768`, `mlkem1024` (preview).

- Generate implements RSA-3072/4096, Ed25519, X25519, ML-DSA, and ML-KEM
  via `00 47 00 <slot> AC{80 <alg> [+AA pin][+AB touch]}` on supported
  YubiKey firmware. Managed public-key reads use authoritative native
  metadata when available, then a stored public key or a suitable certificate.
  The [public-key lifecycle](public-key-lifecycle.md) describes vendor storage
  and legacy compatibility.
- Import accepts PEM or DER private key files. Ed25519, X25519, and
  ML-DSA also accept a 32-byte raw seed. ML-KEM accepts a 64-byte `d || z`
  seed. Raw seeds can be supplied as binary, hex, or base64. For ML-DSA
  and ML-KEM, unencrypted PKCS #8 must include the original seed. If the
  expanded key is also present, it must match the seed. Managed ML-DSA
  import requires a PIV applet reporting 6.0.0 or later and verifies the
  imported public key against native slot metadata. Hardware qualification
  is pending. PIV applets reporting a placeholder version such as 0.0.1
  are ineligible for managed ML-DSA import.
- Sign implements Ed25519 and ML-DSA over the raw message
  (`00 87 <alg> <slot> 7C{82 empty, 81 msg}`). RSA-3072/4096 apply host-side
  PKCS#1 v1.5 type-1 formatting so the challenge is exactly modulus-length
  (384/512 bytes). The format is selected explicitly via `--hash`:
  `--hash sha256` requires a 32-byte message and DigestInfo-wraps it as
  SHA-256, while `--hash none` type-1 pads the message raw without
  DigestInfo. X25519 cannot sign and ML-KEM has no sign
  flow: `key sign` and `key challenge` reject with
  `x25519 cannot sign: use ECDH` (exit 4) and `not supported` (exit 4)
  respectively.
- ECDH: `key challenge <slot> --challenge-hex <64 hex>` on an X25519 slot
  runs `00 87 E1 <slot> 7C{82 empty, 85 peer}` and returns the 32-byte
  shared secret (result kind `ecdh-secret`).
- Decapsulation: `key challenge <slot> --challenge-hex <ciphertext hex>`
  on an ML-KEM slot runs `00 87 <alg> <slot> 7C{82 empty, 86 ciphertext}`
  and returns the 32-byte shared secret (result kind `kem-secret`).
  The ciphertext is 768/1088/1568 bytes for ML-KEM-512/768/1024.
  Encapsulation stays host-side (for example with `crypto/mlkem` for
  768/1024 and circl `mlkem512` for 512):
  the card only decapsulates. Supply `--pin-env`/`--pin-stdin` when the
  slot PIN policy requires verification (the token answers `6982`
  otherwise).
- Certificates can be imported for supported RSA, ECC, Ed25519, X25519,
  ML-DSA and ML-KEM slot keys. The ordinary `cert import` command validates
  the certificate against the slot key. `--raw-cert` remains accepted for
  compatibility. Certificate storage capacity depends on the applet and
  the encoded certificate size. PQ issuer signatures can substantially
  increase certificate size. Save the current certificate with
  `piv cert export <slot> --out previous.pem` before replacing it. Use the
  same `--reader` and `--adapter` options for export and import. A failed
  YubiKey write can leave the slot without its previous certificate. After
  `6581`, managed replacement checks the slot and attempts recovery once if
  the object is empty and independent key evidence matches the previous
  certificate.
  The command still returns `partial-failure` (exit code 7) and reports the
  observed outcome. Run `piv cert export <slot>` with the same target
  options to check the certificate before retrying.
- Public keys for these algorithms export as PKIX PEM or DER. Opaque keys
  also support `key public <slot> --format raw|base64|hex`.

Attestation (`key attest`, INS `00 F9 <slot> 00`) depends on the selected
adapter and device firmware. The attestation slot (F9) stays read-only and
rejects mutation before any APDU.

YubiKey `key delete` uses `MOVE KEY` for slots that need private-key removal.
After success it clears recognized public records and reports
`physical-deletion`. A card response of `6D00` or `6E00` permits replacement
only with `--allow-replacement`. Other errors stop the operation. If the card
reports that the key is already absent, deletion only clears recognized public
remnants.

Use `piv key delete <slot> --allow-replacement --dry-run` to preview the
conditional plan without management credentials. It shows the `MOVE KEY`
attempt and the P-256 fallback for an unsupported command. Application requires
management authentication and confirmation. Noninteractive application requires
`--yes`.

If `GET METADATA` succeeds but omits the slot public key, the plan allows only
`MOVE KEY`. An unsupported-command response then stops before replacement.

Replacement generates a fresh on-card P-256 key using default policies before
clearing the previous certificate and other public records. When native
metadata identifies the replacement key, the adapter verifies and records its
fingerprint before cleanup and returns `logical-deletion`. A repeat resumes
cleanup for a matching marker or returns `already-logically-deleted` if the
public objects are clear. With no key metadata, the adapter clears the public
records without retaining a marker and returns `key-replaced`. A private key
remains in both cases. An unobservable slot may have been empty before
replacement.

If generation has an uncertain outcome or later cleanup fails, the operation
reports a partial failure. On cards without metadata, an old certificate may
still be visible even if its private key was replaced. Treat the slot as
unconfirmed and complete deletion under a fresh plan before relying on its
public records.

Certificate writes need management authentication on YubiKey/SafeNet
tokens: `cert import` and `cert delete` accept `--mgm-stdin`/`--mgm-env`
(or `PIV_MANAGEMENT_KEY`) like the key commands. The CLI checks current
storage before requesting credentials and checks it again before writing.
When a legacy SafeNet mirror has a matching key template, importing an identical
certificate can finish migrating the mirror. Once the objects match, a repeat
import skips authentication and writing after validating the match. SafeNet eToken
Fusion NFC PIV also accepts the existing certificate's public key for comparison
when both tags expose the same certificate. Independent public-key evidence is
required by default on YubiKey. Explicit `--adapter standard` refuses a write
that would replace the slot's only public-key template. In standard mode,
`cert delete` succeeds unchanged for a confirmed absent certificate. For a
present certificate, select an adapter that can preserve the slot's public key
during deletion.

On YubiKey, `cert import --trust-installed-cert-key` can renew a certificate
when native metadata and stored public records supply no key. The command
compares the incoming key with the installed certificate's key to confirm the
stored key association. Proof of private-key possession requires a separate
cryptographic operation. Unexpected read failures, conflicting independent
evidence, and a slot that metadata confirms is empty still prevent import. An
actual write requires the usual management authentication.

Prefer `--dry-run` when available. Use `--yes` only when your automation already validated the target device and credentials.

## Secret handling

Credential-bearing commands accept explicit stdin or environment-variable options. Prefer those mechanisms over shell arguments so that secrets do not leak into shell history or process listings.

APDU traces can contain credential material and token metadata. Route traces to a controlled destination with `--trace-file`, and redact them before sharing.
Managed SafeNet Fusion key import, key deletion and slot reset suppress raw
APDUs within the adapter's mutation scope, including management authentication.
Retired-slot certificate changes also suppress raw APDUs during the
adapter's certificate checks and writes.
Reader selection and separate planning reads can still appear in traces.

## SafeNet Fusion private-key import

On a SafeNet eToken Fusion with admin applet `v4.00`, `key import` accepts an
unencrypted PEM or DER P-256, P-384, RSA-2048, or RSA-3072 private key in an
empty primary slot (`9A`, `9C`, `9D`, `9E`) or retired key management slot
(`82`–`95`, hexadecimal). Use default PIN and touch policies and a 16-byte
AES-128 management key. RSA inputs require two primes and public exponent 65537.
Set `READER` to the exact reader name shown by `piv devices`.

```sh
piv key import 9d --reader "$READER" --alg p256 --in key.pem --dry-run
piv key import 9d --reader "$READER" --alg p256 --in key.pem --mgm-stdin
```

The dry run validates the reader identity, slot, algorithm, policies, and
input key. The live operation checks the admin applet version, authenticates
once, and confirms empty private-key metadata and public objects before
writing. It verifies the installed key metadata and canonical public mirror
before reporting success. An occupied or indeterminate slot is refused.
After `partial-failure`, reconnect and inspect the slot before deciding
whether to clear it. A private component can remain even if no public key
can be exported.

The managed SDK passed physical imports of all four algorithms in slots
`9A`, `9D`, `9E` and `82`–`95` on one Fusion with admin applet `v4.00`.
Occupied slot `9C` was excluded. The standalone import command has offline
coverage. [Physical qualification matrix](safenet-fusion.md#hardware-qualification-matrix)

### Inspecting and clearing one Fusion slot

Use the exact reader and slot from the import. For example, to inspect
retired slot `82` and preview the effect of deleting it:

```sh
piv slot show 82 --reader "$READER" --json
piv key public 82 --reader "$READER" --format pem
piv key delete 82 --reader "$READER" --dry-run
```

`slot show` reports the Fusion key container separately from public storage.
An occupied container with missing public objects can indicate an interrupted
import. If the container state is `unknown`, check **Fusion container error**
(`fusion_container_error` in JSON). For example, a card that denies the
metadata read can return `6982`. The CLI still shows available public
information. An unknown state does not establish that the slot is empty.
Retired-slot cleanup stops if it cannot verify the container metadata.
See [interrupted imports](safenet-fusion.md#interrupted-imports-and-unknown-metadata).

If you intend to discard the slot contents, use `key delete` or
`setup reset-slot` on that slot. Either command removes the **key,
certificate and public objects**. Check the slot again after reconnecting.
There is no need to reset the entire token to clear one slot.
The physical SDK campaign exercised `DeleteKey` and skipped the planned
`ResetSlot` case. [Cleanup results](safenet-fusion.md#hardware-qualification-matrix)

### Managing a certificate in a Fusion retired slot

After importing a key into `82`–`95`, use the same Fusion reader and slot
to install a matching certificate. For example, these commands install,
export and renew a certificate in slot `82`, then preview its removal.

```sh
piv cert import 82 issued.pem --reader "$READER" --mgm-stdin
piv cert export 82 --reader "$READER" --format der --out installed.der
piv cert import 82 renewed.pem --reader "$READER" --mgm-stdin
piv cert delete 82 --reader "$READER" --dry-run
```

When both addresses expose matching key templates, the adapter checks
the token label at `5FFF12` before writing. If the label is missing or
unrecognized, import stops before prompting for management credentials.
See the [Fusion label checks](safenet-fusion.md#retired-slot-certificates).

The renewal must contain the same public key. Reimporting the identical
certificate on a consistent slot requires no management authentication or
write. To remove just the certificate, confirm the slot in the preview,
then run the following commands. The key should still be readable.

```sh
piv cert delete 82 --reader "$READER" --yes --mgm-stdin
piv key public 82 --reader "$READER" --format pem
```

After a partial failure, reconnect and inspect `slot show`, `cert export`
and `key public` before attempting another change. An interrupted renewal
can leave two different certificates for the same key. If import then
reports an unavailable public key, follow the
[certificate recovery steps](safenet-fusion.md#interrupted-renewal-with-independent-certificate-copies)
before using `cert delete` and reinstalling. Both `key delete` and
`setup reset-slot` erase the private key. Generation remains limited to
primary slots. The managed SDK certificate workflow passed with RSA-3072
in slot `83` on the tested card. Other retired-slot certificate combinations
have simulator coverage. [Certificate qualification](safenet-fusion.md#qualification-scope)

## Managed public-key state

`key generate` and `key import` require an adapter that implements the
requested operation. Explicit `--adapter standard` and automatic selection
without a matching adapter return `unsupported-capability` for both
commands. Select a supported adapter for the token model with `--adapter`.
Standard PIV certificate and read commands remain available. Applications
that intentionally need raw key commands can call `piv.Client` directly.

Slot JSON includes `key_state` (physical observation), `managed_key_state`
(persisted logical record), `public_key_source`, `public_key_error`, and
`public_key_consistent`. A recognized replacement has `key_state: "present"`,
`managed_key_state: "absent"`, and `replacement_key_present: true`.
Missing public objects do not prove private-key absence.
Public-key export distinguishes missing keys from conflicts, malformed data,
authorization failures and read errors. `partial-failure` means a multi-command
mutation may already have changed card state; inspect the slot before retrying.
On a YubiKey where metadata confirms private-key absence, repeating
`key delete` clears recognized public remnants after management authentication.
An empty slot with no remnants returns unchanged. If a private key appears after
the user approves public-only cleanup, the command asks for a new plan without
authenticating or writing.

Key deletion dry-run JSON includes `deletion_plan` with the slot, strategy
and observed private-key state, including a `none` plan when the slot is already
empty. A replacement preview additionally reports whether the current key's
identity is observable and whether required marker storage is unavailable. A
preview performs no management authentication.
A replacement preview can run without the management key. Other plans that
require changes can still ask for it to resolve the management algorithm.
Completed managed key deletion and SafeNet slot reset include `deletion` with
the strategy, outcome and resulting private-key state. A SafeNet repeat skips absent public copies and may still issue the vendor
reset because public data alone cannot confirm private-key absence. An
acknowledged reset reports `physical-deletion`.

See [public-key lifecycle](public-key-lifecycle.md) for formats, error codes,
legacy-device limitations and hardware qualification.
