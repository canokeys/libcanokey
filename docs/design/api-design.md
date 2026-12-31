# API contracts

[README](../../README.md) lists implemented features and examples. Rustdoc and the
[experimental C header](../../crates/canokey-c/include/canokey.h) define signatures.

## Upgrading to 0.3

Depend on `canokey` for Rust. Keep `canokey-c` for the C ABI. The header,
ABI version, opaque handles and C feature names are unchanged.

| Previous Rust dependency | Import in 0.3 | Required feature |
| --- | --- | --- |
| `canokey-protocol` | `canokey::protocol` | Always available |
| `canokey-compat` | `canokey::compatibility` | Always available |
| `canokey-admin`, `canokey-ndef` | `canokey::admin`, `canokey::ndef` | Always available |
| `canokey-key` | `canokey::key` | `piv` or `openpgp` |
| `canokey-piv` | `canokey::piv` | `piv` |
| `canokey-openpgp` | `canokey::openpgp` | `openpgp` |
| `canokey-oath` | `canokey::oath` | `oath` |
| `canokey-ctap` | `canokey::ctap` | `ctap` |

The four applet features are on by default. For a smaller build, set
`default-features = false` and select only the features you need.
`ProbeMode::Piv` remains available even without the `piv` feature.
Low-level callers can import `canokey::operation::{conversation, ResponseData}`
and `canokey::StatusWord` directly. Use types from the same version of
`canokey` throughout a conversation.

The `ctap` feature includes ClientPIN. The old `clientpin` feature name
still works as an alias. When migrating code that used CTAP without
ClientPIN, prefer `MakeCredentialParams::new` and `GetAssertionParams::new`.
For struct literals, initialize `MakeCredentialParams::hmac_secret_mc` and
`GetAssertionParams::hmac_secret` to `None` when unused.

## Ownership and execution

| Object | Contents | Application owner |
| --- | --- | --- |
| `DeviceProfile` | Immutable capability snapshot; no connection or authentication state | Device/token context |
| `Operation<T>` | Owned inputs, configuration, protocol machine, current APDU, result/error | One synchronous call or asynchronous use case |

Constructors own the required inputs and copy profile data. You can release the
source profile and FFI buffers once construction returns.

| Action | Contract |
| --- | --- |
| `start` | From Created, return Exchange/Done or failure; construction performs no I/O |
| `command` | Borrow the complete pending APDU in AwaitingResponse; repeatable |
| `advance` | Consume one response containing data and SW1/SW2 |
| `result` / `take_result` | Borrow a completed result repeatedly / transfer it once |
| `error` | Preserve the original typed protocol failure |
| `cancel` | Clear active working data from Created/AwaitingResponse; otherwise a no-op |
| drop/free/close | Release memory; no APDU, logout, reconnect, retry, or rollback |

Invalid-state calls do not replace the stored protocol error. Completion/failure
releases execution secrets; owned results survive until take/drop. Rust borrows
cannot span a mutable operation call. Bindings copy results and close deterministically.

The application holds exclusive access to the connection across the **entire
operation**. Transport failures remain application errors; drop the operation
instead of replaying its command. Cancellation does not stop pending I/O. Drain or
isolate old I/O before connection reuse, and never pass a late response to a new
operation. Connection generations and locks belong to the application.

## APDU/TLV conversations

- Exchange complete command/response APDUs. Disable transport continuation/retries.
- Le distinguishes absent, short 00=256, and extended 0000=65536. Frame budgets
  include headers/status words; extended encoding requires explicit permission.
- ISO 61xx produces GET RESPONSE; 6100 requests up to 256 bytes, within the channel
  limit. Only explicitly safe commands may repeat once after 6Cxx. Never accumulate
  rejected response data or restart authentication/private operations/mutations.
- Chaining checks intermediate acknowledgements and stops on failure. Decode TLV
  after reassembly.
- Definite-length BER preserves order and duplicates. Semantic parsers check
  required/unique fields, lengths, bounds and trailing bytes without panicking.

`OperationOptions` bounds each frame, input bytes, cumulative response bytes and
exchange count. Defaults are 1 MiB cumulative response data, 4096 exchanges and TLV
depth 16. These are host budgets, not device capacity claims. Known unencodable
commands fail before transmission; no-progress continuation fails promptly.

## Profiles and probing

Actual firmware text/version, model, serial bytes and PIV application version are
separate observations. PIV compatibility version never substitutes for firmware.
`probe_device` reads Admin firmware/model/serial; default PIV mode then selects PIV,
reads its version and reads algorithm configuration only where probing is known safe.
Minimal mode stops after Admin. Probe performs no credential attempts or writes.
A four-byte serial already observed by a bootstrap conversation may be supplied as
`ProbeOptions::observed_serial`; the probe records it and skips its own serial
read, avoiding a duplicate read at connection establishment.

Check `CapabilityStatus::support` for `Supported`, `Unsupported` or `Unknown`.
Its evidence distinguishes device observations, hardware and firmware rules,
and fallback behavior. Only recognized unsupported statuses for optional
commands downgrade a probe. Protected discovery leaves support unknown with
a warning. Required command failures and malformed responses propagate.

Probe changes applets and must not interrupt authentication. Reconnect requires a
new profile. Configuration changes or uncertain writes invalidate relevant profile
observations; ordinary key/certificate changes invalidate application caches.
`MutationResult::profile_effect` does not refresh either cache automatically.

Only the Admin version selects the firmware series. The following values
are observations for standard builds. Development and restricted builds
can differ even when they report the same Admin version. See the
[firmware changelog](../../README.md#firmware-changelog) for build differences.

| Admin firmware | CTAP firmwareVersion | PIV GET VERSION | OATH SELECT |
| --- | --- | --- | --- |
| 4.0.0 | 400 | 6.1.0 | 6.1.0 |
| 3.1.x | 310 or 312 | 6.0.0 | 6.0.0 |
| 3.0.x | 201 | 5.7.0 | 6.0.0 |

The library applies shared rules to each of the 3.1.x and 4.0.x release series.
It preserves the reported firmware text, patch number and suffix. Development
builds use their declared numeric base version, reported by
`DeclaredBaseVersion`. Unrecognized series such as 3.2.x or 4.1.x have
`LatestKnownFallback` evidence. Features that require a recognized layout or
write policy then fail with `CapabilityUnknown`.

### Device compatibility matrix

The existing Admin model read (`00 31 01 00 00`) supplies `DeviceProfile::kind()`.
The parser matches the complete name, optionally prefixed by `CanoKey `, and
retains the original text in `info().model()`. Missing, historical and other
names yield `DeviceKind::Unknown`. Serial numbers, reader names and card links
never identify a model. The enum values have no wire meaning.

| Hardware or operation | Dev | Canary | Nano | Air |
| --- | --- | --- | --- | --- |
| Role | Diagnostics | Product | Product | Product |
| Card links | USB | USB and NFC | USB | NFC |
| Global NFC control | No | Yes | No | No |
| NDEF | No | Yes | No | Yes |
| PASS, USB keyboard, WebUSB | Firmware dependent | Yes | Yes | No |
| OATH calculation, WebAuthn | Firmware dependent | Yes | Yes | Yes |
| OpenPGP and PIV routes | USB | USB and NFC | USB | NFC |
| Physical touch and LED | Yes | Yes | Yes | No |
| Maximum byte 5 write mask | `2B` | `3F` | `2B` | `34` |
| Whole-device reset presence | Touch | Touch over USB | Touch | NFC power-on |

`capabilities()` describes hardware limits. `capability(key)` applies the
applicable hardware, build, firmware and runtime rules. A known hardware
exclusion returns `UnsupportedFeature` before SELECT or authentication.
Unknown models retain the historical firmware gates for existing commands.
Unknown hardware queries remain `Unknown`. A PIV operation still requires
independent PIV discovery. An applet reset through Admin requires that applet
to exist and requires Admin authorization even when applet access is disabled.

`ConnectionMedium` describes the last link to the card. Use `Usb` for direct
CCID or WebUSB and `Nfc` for an external contactless PC/SC reader, even if
the reader plugs into USB. The default is `Unknown`. Set it on a fresh probe
with `probe_device(options)?.with_medium(link)?` or copy a same-connection
profile with `profile.with_medium(link)?`. Impossible links fail with
`UnsupportedFeature`. Raw commands and selected-context helpers that receive
no profile cannot check hardware.

`Capability::Nfc` describes the interface. `AdminNfc` describes global switch
control. `profile.medium()` describes the actual link. Independent permissions
are queried with `profile.applet_enabled(AppletFeature::OpenPgpNfc)` or
`AppletFeature::PivNfc`. These switch queries remain unknown without a
configuration observation unless the feature is unavailable. Mixed USB/NFC
permissions on a dual-interface device require an explicit medium. The
operation then checks the corresponding route only.

### Firmware and PIV discovery

PIV re-selection clears authentication on the supported 2.x and 3.0.x firmware.
The 3.1.x and 4.0.x release series preserve authorization on repeated PIV SELECT.
Use explicit authentication or a caller-owned selected transaction. Historical
final APDUs carry short Le.

PIV EE configuration reads start at 3.0. On 3.0.x an unauthenticated read
fails with `SecurityStatusNotSatisfied` at construction. Supply `Management`,
`PinAndManagement` or a caller-authenticated `Existing` transaction.
On 3.1.x and 4.0.x, reads are public and writes require management authorization.
The library supports EE writes from 3.1. On 3.0.x, firmware also accepts
management-authorized EE writes, but the library only exposes reads.

RSA-2048, P-256 and P-384 use fixed IDs `07`, `11` and `14`. The EE record
starts with an enable byte (default `01`), followed by the extension IDs
in the order below. Skip entries marked —. Values are hexadecimal defaults.
Read the actual map before interpreting a stored key. In particular, the
3.1.x default for ML-KEM-768 (`E3`) identifies ML-DSA-65 on a default 4.0.x card.

| EE field | 3.0.x (7 bytes) | 3.1.x (10 bytes) | 4.0.x (16 bytes) |
| --- | --- | --- | --- |
| Ed25519 | E0 | E0 | E0 |
| RSA-3072 | 05 | 05 | 05 |
| RSA-4096 | 16 | 16 | 16 |
| X25519 | E1 | E1 | E1 |
| secp256k1 | 53 | 53 | 53 |
| P-521 | — | 15 | 15 |
| SM2 | 54 | 54 | 54 |
| ML-DSA-65 | — | E2 | E3 |
| ML-KEM-768 | — | E3 | E6 |
| ML-DSA-44 | — | — | E2 |
| ML-KEM-512 | — | — | E5 |
| Ed448 | — | — | E8 |
| X448 | — | — | E9 |
| ML-DSA-87 | — | — | E4 |
| ML-KEM-1024 | — | — | E7 |

The default 4.0.x record is `01 E0 05 16 E1 53 15 54 E3 E6 E2 E5 E8 E9 E4 E7`.
On 4.0.x, `DeviceProfile::algorithm_from_wire_id` identifies existing keys
using a valid 16-byte map even with extensions disabled. Both GET METADATA
and the metadata directory use this lookup. Missing, incomplete or invalid
maps cannot supply extension IDs. Unknown IDs remain in the raw fields.
The 4.0.x map requires distinct IDs, excludes 00, 03, 07, 0A, 11, 14 and FF,
and permits 06. EE writes require the full series-specific map, including
valid IDs for disabled 4.0.x maps.

`AlgorithmConfig::wire_id` and `DeviceProfile::algorithm_wire_id` hide disabled
extensions. Use `key_algorithm_support` to check operation support. Generation,
import and private-key operations still require enabled IDs on 4.0.x.
3.1.x and 4.0.x PIV commands use short APDUs, with chaining for permitted long inputs.

After an acknowledged 2.x Admin 40/07 write, callers may create a new immutable snapshot using
`with_legacy_piv_extensions(bool)` (C: `cnk_profile_with_legacy_piv_extensions`).
This records caller-confirmed enablement and uses firmware-fixed IDs; it never
fabricates an `AlgorithmConfig` response. Absent enablement remains Unknown and
explicit false is Unsupported. Lost responses and reconnections require renewed
evidence. Ed/X private-operation fix gates remain separate from the switch.

`piv_sign_decrypt_algorithm_support` and
`cnk_profile_piv_sign_decrypt_capabilities` include firmware-based support when
the extension state is unobserved. This applies to RSA-3072/4096 on 2.0.0/2.0.1
and 3.0.0–3.0.3, and Ed25519 on 3.0.1–3.0.3. These decisions use
`FirmwareMatrix` evidence. An observed configuration or explicit legacy switch
value takes precedence. The existing strict capability queries continue to gate
generation and import.

Callers that have identified the target key may opt in with
`sign_with_legacy_defaults`, `decrypt_with_legacy_defaults`, or
`CNK_PIV_ALLOW_LEGACY_DEFAULT_IDS` on the C classic sign/decrypt factories. The
card can reject an attempt if its actual configuration differs. The operation
retains the original status word and sends no second key command. Use caller
transport options that allow an extended APDU and fit the whole command for
large inputs. On 2.0.x and 3.0.x, GENERAL AUTHENTICATE requires a single command
APDU. ISO GET RESPONSE continuation remains available.

## Authentication and PIV values

By default operations select once, then apply `Access::None`, `Pin`, `Management`
or `PinAndManagement` before their target. None does not assert an authenticated
session. Management precedes PIN so VERIFY stays next to PIN-always operations.
Verify success is not an authorization object surviving SELECT or reconnect.

Management authentication explicitly chooses External or Mutual. Mutual takes a
fresh caller-supplied CSPRNG challenge (3DES eight bytes, AES sixteen). The library
owns block cryptography and constant-time verification. It never tries default
credentials or silently downgrades algorithms or modes.

| Value | Boundary |
| --- | --- |
| `Slot` | Primary 9A/9C/9D/9E or checked retired index 1..20 (82..95); management 9B is not an asymmetric slot |
| `Pin` / `Puk` | Own 6..8 bytes with FF padding on the wire. Eight-byte PUKs may contain any byte |
| `PinStatus` | Verification/retry fields may be unknown; query 63Cx is data, submitted-PIN 63Cx is failure |
| `ObjectData` | Normalized container value; proven legacy exceptions remain narrow |
| `Certificate` | Unwrapped payload and original compression flag; no X.509 syntax/trust validation |
| `Metadata` | Key/PIN/PUK/management observations; optional fields and Known/Unknown(raw) enums; unknown values cannot build commands |
| `PublicKey` | RSA unsigned big-endian n/e, uncompressed SEC1 points, raw Ed/X/ML bytes; pure SPKI conversion without mathematical key validation |
| `PrivateKeyMaterial` | Checked fixed-width scalars or typed seeds/CRT components; RSA consistency and implicit exponent 65537 remain caller responsibilities |
| `Signature` | Algorithm and explicit encoding; original card bytes, with pure EC DER/P1363 conversions |

On 4.0.x every profile-aware PIV operation checks PIN fields before I/O,
including batch, selected credentials and explicit access. Provide 6–8 ASCII
digits. The legacy raw form also accepts trailing FF padding. A malformed
PIN returns `InvalidPin`. CHANGE PIN checks both PINs and RESET RETRY COUNTER
checks only the replacement PIN. Neither grants a fresh PIN Always verification.
A submitted credential returning 63C0 failed with zero retries remaining.
6983 means it was already blocked. Empty VERIFY reports both as blocked.

Certificate containers require exactly one nonempty 70 field, optional 71=00/01
(absent means uncompressed), and optional empty FE. Duplicate/unknown/malformed
fields and trailing gzip members/data fail. Input and decompressed output are
bounded; gzip CRC/size must match. An empty/malformed container is not an empty slot.
Certificate deletion does not delete a key. Writes are not rolled back on failure.

Signing inputs distinguish RSA encoded blocks (caller hashing/padding), ECDSA
digests (order-bit truncation and short-value padding), nonempty Ed25519 messages,
and SM2 digests (caller computes SM3(ZA||M)). SM2 returns DER on legacy supported
firmware and P1363 on 3.1.x and 4.0.x. Read `Signature::encoding()` to select
the decoder. Verify the signature independently of the encoding conversion.

`sign_streaming` supports ML-DSA, randomized Ed25519/Ed448 and full-message
SM2. All message modes accept empty messages. The 3.1.x ML-DSA-65 mode
uses an empty context and message field 81. On 4.0.x, all three ML-DSA
sets accept the same form, optional context field 87 (at most 255 bytes)
before field 81, or field 88 with a 64-byte external FIPS 204 message
representative. The request starts with empty field 82 and the signature
returns in field 82.
Randomized Ed25519 and Ed448 use selector FF. On 4.0.x the classic modes
accept 1–544 message bytes. Earlier Ed25519 support accepts 1–512 bytes,
except on 3.0.2, which signs exactly 32 bytes regardless of input length.
The library rejects shorter and longer messages on that release.
Use `piv_classic_eddsa_lengths()` for the range. The C field
`max_ed25519_message` reports its upper bound. Both Ed448 modes return a
114-byte signature.
SM2 accepts an optional 1..32 byte identity and always starts a chain.
Firmware TLV lengths bound the body to 65535 bytes in addition to host budgets.

ML-DSA imports use tag 09 with a 32-byte seed. ML-KEM imports use tag 0A
with a 64-byte `d || z` seed. Generation and metadata use raw public keys
under 86 for 3.1.x and under 87 (ML-DSA) or 88 (ML-KEM) for 4.0.x.

| Algorithm | Public key bytes | Signature bytes | Ciphertext bytes |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1312 | 2420 | — |
| ML-DSA-65 | 1952 | 3309 | — |
| ML-DSA-87 | 2592 | 4627 | — |
| ML-KEM-512 | 800 | — | 768 |
| ML-KEM-768 | 1184 | — | 1088 |
| ML-KEM-1024 | 1568 | — | 1568 |

Ed448 and X448 import under 06, using a 57-byte seed or a 56-byte
little-endian scalar respectively. Their raw public keys use 86.

RSA decrypt returns a raw modulus-sized block without unpadding. ECDH checks
uncompressed peer points using RustCrypto. X25519 and X448 take 32 or 56
RFC 7748 bytes under tag 85 and reject all-zero results.
`decapsulate_with_algorithm` and `BatchRequest::DecapsulateWithAlgorithm`
select ML-KEM-512, -768 or -1024 with the exact ciphertext size above.
`decapsulate` and `BatchRequest::Decapsulate` select ML-KEM-768. Ciphertext
uses tag 81 on 3.1.x and 86 on 4.0.x. All sets return 32 secret bytes
under tag 82 without a KDF. Implicit rejection does not authenticate the sender.
`agree_sm2` takes role,
peer static/ephemeral points, identities and key length up front; it returns an own
public ephemeral point and a key derived by the firmware's SM2 KDF. The initiator
reads policy first and rejects PIN-always because the two GA steps cannot preserve
that authorization. Peer networking and key confirmation remain caller-owned.

The compact directory uses a fixed five-byte header with a single-byte payload
length, including values above 127 (not BER long-form). Version 1 has at most 24
six-byte entries. Unknown versions retain their payload without guessed decoding;
unknown/duplicate slots, flags and inconsistent key fields remain diagnostic entries.
Names are at most 78 UTF-16LE bytes without NUL/unpaired surrogates; empty clears
an attribute. Moving/deleting keys leaves certificate objects in their original slots.

`reset_pin_puk_retries` requires management then PIN and restores both credentials
to firmware defaults. PIN retries are 1–10 on 4.0.x and 1–15 on 3.1.x.
PUK retries are 1–15 on both. Attempted writes invalidate credential caches,
even on failure.
Batch requires an immediately preceding explicit VERIFY and discards assumed
management authorization afterward. Algorithm-configuration writes must end a Batch
and require reprobe. `reset_piv` never exhausts retries itself; firmware requires both
credentials already blocked. On 4.0.x both PIV reset paths restore the
default algorithm map and F9 policies and label. They retain the F9 key
and certificate. Reprobe before reapplying any custom IDs. Attestation
returns DER without trust verification.

Applications own file I/O, private-key decoding, CSR policy and certificate
trust. The optional `canokey::x509` API inspects certificates without card I/O.
[x509-info](https://github.com/canokeys/x509-info)

## Admin

`admin::operation` owns a Request and optional Admin PIN (6..64 unpadded bytes).
It selects once and authenticates explicitly before protected commands.
`admin::operation_with_access` takes an explicit `Access` policy instead:
`Access::Existing` sends no SELECT and no implicit VERIFY, reusing the caller's
selected Admin transaction and card authorization. As in PIV, this is an
execution policy, not proof of live authentication; firmware answers 6982 for a
protected request without prior verification. `Request::VerifyPin` carries no
PIN of its own and is rejected under `Existing`; PinStatus and ChangePin send
only their own VERIFY or CHANGE PIN command. PinStatus under `Existing` is the
no-SELECT Admin PIN status entry: a single empty VERIFY. Empty VERIFY
returns status data; submitted-PIN failures retain AdminPin and retries. The
corresponding PIV profile-free no-SELECT entry remains `piv::get_pin_status_selected`.

`FactoryReset` rejects a supplied PIN. It sends `00 50 00 00 05` plus ASCII
`RESET` once. Firmware requires **zero remaining Admin retries** and verifies
presence before erasing anything. The library never submits guesses to reach
this state. On touch hardware, current firmware requires five fresh short
touches with releases. Canary requires explicit USB and rejects NFC. Air
requires explicit NFC and a fresh, unconsumed one-time presence grant from the
current NFC power-on. The card owns the grant and its expiry. An unspecified
link for Canary or Air, or an unknown product on NFC, yields
`CapabilityUnknown`. No grant is inferred from a successful SELECT.
Individual applet resets destroy the named applet's data using Admin
authorization. CTAP and PASS reset gates are independent.

Configuration patches read current state, preserve unspecified fields and only write
changes. The LED, NDEF read-only, NDEF enable and WebUSB landing controls
have separate gates. Byte 5 uses bits 0 through 5 for PASS, OpenPGP USB,
OpenPGP NFC, PIV USB, PIV NFC and WebAuthn. `admin_feature_mask()` requires
the modern layout and intersects the hardware ceiling with any confirmed
build limits supplied through `with_available_features(mask)`. Unknown
request bits or values outside the requested mask are invalid arguments.
Requesting even one unavailable bit rejects the entire patch before VERIFY.
The full feature write uses `(original & !feature_mask) | feature_values`.
Inactive or hardware-inapplicable bits outside the patch survive unchanged.

After reading a modern `Configuration`, use
`profile.with_applet_configuration(config.ndef_enabled(), config.features())?`
to apply current switches without extra I/O. A disabled feature can still be
re-enabled. Current switch values cannot establish build limits.
Unknown feature bits remain observable and prevent unsafe feature overwrites.
All patch fields are checked before the first write. Writes persist separately:
`Outcome::confirmed_writes` is available through progress even after failure, and
`reprobe_required` is set before a profile-affecting write is exposed. An unacknowledged
write may still have changed the device. Invalidate credential/object caches on their
mutation attempts too. Neither progress nor completion is an automatic refresh.

PASS slot access requires Admin PIN authorization and firmware 3.0.0 or newer.
`Request::PassSlots` reads each slot's mode and available flags or credential
name. Stored passwords and HMAC keys are write-only. `Request::SetPassSlot`
takes a Short or Long slot with Off, a printable ASCII password of at most
32 bytes, or a 20-byte HMAC-SHA1 key. Configure OATH slots through OATH
`SetDefault`. Slot writes require reprobe. C callers use `CNK_ADMIN_PASS_SLOTS`
and copy the raw dump with `cnk_operation_result_copy_bytes`.

On 3.1.x and 4.0.x, CTAP SM2 configuration contains two signed big-endian i32
identifiers. The 3.1.x defaults are curve `9` and algorithm `-54`.
Current 4.0.x defaults to `-65537` for both curve and algorithm
(`Sm2Configuration::DEFAULT_4_0`). Existing devices may retain earlier or
custom values. Read the pair before choosing identifiers. Both series reserve
curves 0–8 and 256–259 and COSE algorithms
`-7`, `-8` and `-49`. Firmware 4.0.x additionally reserves `-9`, `-19`, `-35`,
`-48`, `-50`, `-51` and `-53`. Later 3.x builds with ES384 also reserve
`-35`. Check GetInfo for build-specific conflicts. `ConfigureSm2` uses
`DeviceProfile::validate_ctap_sm2_ids` to reject reserved input with
`InvalidArgument` before SELECT or VERIFY. It checks the merged pair after
the read and before any write. An explicit replacement can repair an old ID.

Keyboard map commands on these series require PASS hardware and
Admin authorization for reads and writes. INS 46 uses P1 zero and P2 zero
for the layout or one for the 256-byte table. INS 45 chains the 256-byte
write with the layout ID in P2. Air lacks physical touch and LED controls.
On 4.0.x, `piv_touch_policy_support()` permits Always and Cached policies
on Air, including Always for the management key. PIV checks NFC presence
within 15 seconds of power-on for each protected operation. USB touch caching
cannot extend this window. OATH physical touch and OpenPGP UIF remain unavailable
on Air.

### Historical Admin layouts

Actual firmware chooses `AdminConfigurationLayout`: 1.3 has seven bytes ending
in OpenPGP touch flags/cache time; 1.5.2–1.6.1 has five configuration flags;
1.6.2–2.x adds keyboard return; 3.0 reserves bytes 1/5; 3.1 uses byte 5 for applet
feature bits. Reads return `Value::LegacyConfiguration` before 3.1. Optional
getters never invent NDEF/WebUSB or keyboard flags. Common configuration patches
preserve all unrelated fields; feature-mask writes require 3.1.

Explicit historical requests cover keyboard interface, keyboard return, the 2.x
PIV extension switch and 1.3 OpenPGP touch settings. Admin 09 is touch configuration
only on 1.3 and CTAP reset only from 3.0. Factory/app-specific resets never block
PINs or guess credentials. Old configuration/flash reads require supplied Admin
PIN; NFC status requires it on 3.0.0 but not from 3.0.1. Core-commit/app-usage reads
require 3.1.x or 4.0.x.

3.0.x CTAP SM2 reads return `LegacySm2Configuration` with one enable flag and eight
uninterpreted native-layout identifier bytes. The defaults are disabled,
curve `9` and algorithm `-48`. `WriteLegacySm2` copies this explicit
nine-byte payload. Use the eight-byte big-endian identifier patch API on 3.1.x
and 4.0.x.

C request IDs 20–24 expose the historical writes without changing descriptor size.
Admin result kinds 8/9 distinguish legacy configuration/SM2; byte-copy getters return
the original payload. Applications select its interpretation from actual firmware.

## OATH

`oath::operation` selects once and performs explicit mutual HMAC-SHA1 validation
when the caller supplies an access key and fresh eight-byte challenge. SELECT-only
returns observations; it does not create a login handle. A protected applet without
a supplied key fails before the target. A supplied key on an unprotected applet also
fails instead of silently dropping validation. Password derivation is a pure PBKDF2
helper using the SELECT handle as salt; connection and password prompts stay outside.

Names are opaque 1..64 byte values. PUT owns 1..64 secret bytes, four through eight
digits, explicit properties and initial HOTP counter. CanoKey increments HOTP
before calculating, so initial N produces N+1 on first use. Time steps and fresh
randomness always come from the caller. SHA-1/256/512 calculations expose either full
HMAC bytes or dynamic truncation; CalculateAll retains HOTP/touch markers. Optional
decimal conversion returns secret-owned ASCII bytes without logging codes.

On current 4.0.x firmware PUT replaces a same-name credential including its
counter and properties. The card clears matching PASS bindings first. Even
a failed replacement can leave the old credential unbound. Use SetDefault
again for a replacement HOTP credential. Increasing TOTP requires an unsigned
eight-byte big-endian challenge strictly greater than the stored value,
initially zero. CALCULATE and CALCULATE ALL return 6982
(`SecurityStatusNotSatisfied`) on replay. The card checks all eligible entries
before the first page. After uncertain completion use a higher challenge.

The conversation engine supports OATH 06/A5, not ISO GET RESPONSE. After nonempty
9000 it may send a speculative SEND REMAINING; only an empty 6985 in that context
means completion. An error following 61xx remains an error, and empty 61xx fails for
lack of progress. No OATH calculation, mutation or continuation retries 6C. Lost
responses and later-page failures may leave HOTP/increasing-TOTP state changed;
no result getter, retry, cancel or drop can recover or roll back that state.

`Request::SetDefault` marks an existing HOTP credential as the default emitted on
touch through keyboard emulation; it sends INS 55 with the name as
`71 <len> <name>` and mutates the on-card PASS configuration state, so deleting
the credential clears the slot firmware-side. Only HOTP credentials are eligible:
a TOTP name returns 6985 (ConditionsNotSatisfied), and a missing name returns
6984, mapped to NotFound in command context like Delete/Rename/Calculate. As a
mutation it is never replayed after a lost response.

On 3.1.x and 4.0.x, `Request::GetSerial` returns the four-byte device serial.
`Request::ChallengeResponseHmac` returns the 20-byte HMAC-SHA1 response from
a PASS slot for a challenge of at most 64 bytes. Configure the key through
the Admin PASS slot API. An unconfigured HMAC slot returns `NotFound`.
Pass no OATH access key for either request, including on protected applets.
Air supports OATH calculation and the independent serial read. It rejects
`SetDefault` and PASS HMAC challenges before OATH authentication.

### Historical OATH commands

`Capability::Oath` covers baseline operations. `OathLegacy` selects the 1.3
instruction set; `OathModern` authorizes access codes, rename and SHA-512 from
1.5.2. `OathFullResponse` and `OathRenameCollisionCheck` start at 2.0.
`OathSetDefaultSlots` selects the two-slot SET DEFAULT dialect from 3.0.0
(P1 = touch slot 1/2, P2 = append-enter); older recognized firmware uses the
legacy single-slot wire form with P1/P2 zero, and requesting a Long slot or
append-enter there fails construction with InvalidArgument before any I/O. Legacy
SELECT returns `Outcome::LegacySelection`, with an optional independently observed
Admin serial and no synthetic version or password salt. Legacy LIST retains its
digit metadata. C result kind 5 represents legacy selection; copy field 5 returns
the observed serial when present, and info.flags bit 0 reports its presence.

Old final APDUs carry explicit Le. LIST and CalculateAll use 06 on 1.3 and A5
on modern firmware, including a bounded poll after a nonempty successful page.
Before 3.0.1, `OathReliablePagination` is Unsupported: firmware may omit records
at page boundaries. Success does not prove completeness, and calculations are
never replayed to compensate. Full-response requests fail before execution on
pre-2.0 firmware; ordinary rename remains available without a collision guarantee.

## OpenPGP

`openpgp::operation` owns a Request and optional explicit Access. PW1-sign (81),
PW1-other (82) and PW3 (83) remain distinct; private operations require the correct
reference. Empty VERIFY observes credential state and can clear a PW1 mode. Failed submitted
passwords can return 6982 without retries; errors retain their credential reference.
Change/unblock commands own old||new or reset-code||new and perform no extra VERIFY.

Key operations read wrapped 6E/73 algorithm attributes before authentication under
the same SELECT. Expected algorithms must match; generation/import do not silently
change attributes. Explicit attribute replacement discards the old key. RSA-2048/3072/
4096, P-256/384/521, secp256k1, Ed25519 and X25519 have independent OpenPGP
evidence. Firmware 4.0.x adds Ed448 (`16 2B 65 71`) for signing and
authentication and X448 (`12 2B 65 6F`) for key agreement in the decryption
slot. Both return raw public keys in tag 86.

RSA signing sends caller-prepared DigestInfo and applies PKCS#1 v1.5 on card; EC sends
short digests and returns fixed-width r||s; Ed25519/Ed448 send complete messages within
short-APDU limits. RSA decipher
sends an explicit zero padding indicator and returns firmware-unpadded plaintext.
ECDH/X25519/X448 return raw shared bytes; peer validation and OpenPGP KDF remain caller
policy. Neither private operation is retried on 6C. Import uses typed RSA CRT or EC
scalar/seed fields, 4D/7F48/5F48 and bounded command chaining, without logging keys.

On current 4.0.x firmware, cancelled or expired user interaction during
signing, authentication, deciphering or key agreement returns 6600
(`ConditionsNotSatisfied`). A single-use PW1 signing grant is consumed.
On NFC, enabled UIF uses a 15-second power-on window. Air omits the
button feature object 7F74, UIF objects D6–D8 and touch cache 0102.

Certificates select their occurrence after PW3 verification and immediately before
GET/PUT. Partial certificate/import/password/reset writes are never rolled back;
callers invalidate affected caches even on uncertain completion. Retry reset restores
PW1/PW3 defaults; Terminate and Activate are separate explicit operations. Fingerprints
and timestamps are caller-supplied writes. DO parsers preserve unknown values without
identity/trust validation. Current firmware has no KDF DO/configuration implementation.

### Historical OpenPGP formats

Objects 65/6E/7A return their contents before 2.0 and wrapped objects from 2.0.
Algorithm information is absent before 1.6.1, bare through 3.0.2 and wrapped
in FA from 3.0.3. `parse_with_profile` and `data_object_contents` use
the reported firmware to select the layout. `ReadData` preserves the
original bytes. OpenPGP accepts definite BER, including fixed-width lengths.
Other TLV readers keep their strict default.

Key operations read current attributes in 6E even when FA is unavailable.
Pre-2.0 RSA generation accepts only 2048 bits. P-521 requires 3.1.
Short ECDSA digests are left-padded from 3.0.2. UIF starts at 1.5.2 and retry reset at 3.1.
Old Ed/X public-key responses have one extraneous trailing byte until 1.6.1;
only that exact evidenced layout is normalized. On 1.3, short-Weierstrass ECDH
returns a point; Derive extracts its fixed-width X coordinate as the shared secret.
Neither normalization validates a peer or applies an OpenPGP KDF. X25519 import
bytes remain caller-supplied firmware bytes; the library never reverses them.

Final historical APDUs use explicit Le. Certificate occurrences remain sig=0,
dec=1, aut=2. Only explicit Activate accepts empty SELECT status 6285 and proceeds
to 44; unrelated requests preserve the failure.

## NDEF

Use `ndef::read_capability_with_profile`, `read_message_with_profile` and
`write_message_with_profile` to reject Dev, Nano and observed disabled NDEF
before SELECT. The profile-free forms perform discovery on the card.

The NDEF applet (`D2 76 00 00 85 01 01`) stores one message. Its 15-byte
capability container (file `E103`) supplies the data file ID, write access
and file size. `NdefCapability` reports the usable capacity after subtracting
the two-byte big-endian message length (NLEN), capped at 1022 bytes.
READ and UPDATE BINARY use explicit offsets and short APDUs with at most
240 bytes per chunk, subject to the caller's exchange limits.

Reads check NLEN against capacity before reading message bytes. Writes
copy the input at construction. Both paths zeroize owned message buffers
and redact them from `Debug`. A write checks capacity and access before
clearing NLEN. An empty message needs only that update. A nonempty
replacement writes the chunks, then commits the final NLEN. If a response
is lost, read the message again before deciding whether to retry.

| Condition | Error |
| --- | --- |
| Applet SELECT returns `6A82` (absent or disabled) | `UnsupportedDevice` |
| File SELECT returns `6A82` | `NotFound` |
| Read-only file on write or status `6982` | `SecurityStatusNotSatisfied` |
| Write exceeds capacity | `LimitExceeded` |
| Status `6985` | `ConditionsNotSatisfied` |
| Malformed container, invalid NLEN or short read | `InvalidResponse` during parsing |

## CTAP

### Selection and transport

Use `ctap::for_profile(&profile, || ctap::get_info(Default::default()))?`
to check WebAuthn access before construction and bind the operation to the
profile's link. A later attempt to change that link returns `InvalidArgument`.
For standalone operations without a profile, call `.with_medium(link)?`
before start. This applies to GetInfo, ClientPIN, Credential Management,
Authenticator Config, large blobs, CTAP2 and U2F. All share one selection
state machine and the operation's normal exchange budget.

| Card link | First SELECT AID | On SELECT `6A82` |
| --- | --- | --- |
| USB CCID or WebUSB | `F043414E4F464944` | Try `A0000006472F0001` once for legacy firmware |
| NFC | `A0000006472F0001` | Fail immediately |
| Unknown or omitted | `F043414E4F464944` | Same fallback as USB |

Both selectors use `00 A4 04 00 08 <AID>` without Le. The USB management
AID is required on direct USB from 3.1.2. Selection completes before the
first command. No later error can cause reselection or replay.
Use `ctap::transceive` for a raw CTAP message beginning with its command
byte. `select_application` selects only. `transceive_selected` requires a
caller-owned selected context and omits SELECT. The library wraps messages
in `80 10 00 00`, chains long commands when extended APDUs are unavailable
and handles 61xx with `80 C0 00 00`. CTAP commands never retry on 6Cxx.

A final SELECT failure of 6A82 maps to `UnsupportedDevice`. ISO 6985 maps to
`ConditionsNotSatisfied` and 6D00 to `UnsupportedFeature`. The ISO status
is available in `Error::status_word`. A successful ISO response must include
a CTAP status byte. Raw exchanges expose it through `CtapResponse::status`.
Typed operations classify CTAP failures in the command phase and retain the
byte in `Error::application_status`. See `canokey::ctap::status` for the mapping.

### Authenticator reset

`AuthenticatorInfo` exposes `transports_for_reset()`, `long_touch_for_reset()`,
`authenticator_config_commands()`, `max_pin_length()` and `attestation_formats()`
when advertised. Missing fields remain `None`. Credential transports and reset
transports can differ. For current 4.0.x use
`ctap::for_profile(&profile, || ctap::reset(Default::default()))?`.
It rejects NFC reset on Canary before SELECT. Specify the link on Canary and Air.
An unknown product on NFC gives `CapabilityUnknown`. Profile-free factories
cannot check product restrictions.

The card admits CTAP reset within ten seconds of power-on. USB requires a
fresh press and release, held for at least five seconds when long touch is
enabled. Air uses a live NFC presentation and omits long-touch configuration.
A successful reset wipes FIDO credentials, PIN and policy. Admin applet reset is separate.

### WebAuthn requests

Read `get_info` before choosing algorithms or options. Use `make_credential`
for registration and `get_assertion` for authentication. Hold the connection
exclusively until all `get_next_assertion` calls complete. The application
constructs clientDataJSON, enforces origin and relying party policy, checks
attestation trust and verifies assertion signatures. Unknown COSE algorithms
retain their original CBOR maps, excluding keys with private components.
For configured SM2 use the raw advertised ID in `CoseAlgorithm::Unknown(id)`
and check the returned EC2 curve against the Admin configuration. Private
IDs do not establish a universal algorithm assignment. On 4.0.0,
ESP256 (`-9`), ESP384 (`-51`) and Ed25519 (`-19`) resolve to ES256 (`-7`),
ES384 (`-35`) and EdDSA (`-8`) respectively.
Current 4.0.x registration requires provisioned P-384 packed attestation.

Across 3.x and 4.0.0, GetInfo advertises up to 32 bytes per `credBlob`
and 4096 bytes for the entire serialized large-blob array. The credential
list limit applies to one request. Query remaining discoverable credentials
separately when planning resident registrations.

| Input | Constructor checks | Error |
| --- | --- | --- |
| RP ID in `make_credential`, `get_assertion`, `get_pin_token_with_permissions` or `set_min_pin_length` | 1–254 UTF-8 bytes per supplied ID (`ctap::MAX_RP_ID_LEN`) | `InvalidArgument` |
| Plaintext PIN, including both PINs on change | Valid UTF-8, at least four Unicode code points, at most 63 bytes, no NUL even at the end | `InvalidPin` |
| `set_min_pin_length` | Minimum of 4–63 code points and at most four RP IDs | `InvalidArgument` |

These checks run before I/O. Only the encoder adds PIN padding. The device
enforces its stored minimum and rejects attempts to lower it.

### ClientPIN and authenticated operations

ClientPIN is part of the `ctap` feature.

On current 4.0.x firmware the idle token lifetime is 19.8 seconds for NFC
and 30 seconds for USB. Only successful token use refreshes it, with a
600-second absolute limit. Expiry also ends token-authorized enumeration,
assertion continuations and large-blob uploads.

- Supply a fresh random 32-byte P-256 scalar to `get_key_agreement`. Protocol
  v2 encryption also requires a fresh random 16-byte IV per call. Pass
  `None` for the IV under v1. Protect all PINs, session keys and tokens.
- Use `get_pin_retries`, `set_pin` and `change_pin` for PIN management.
  `get_pin_token` grants only makeCredential and getAssertion permissions.
  Use `get_pin_token_with_permissions` for other permissions or an RP binding.
- For registration and assertions, pass `PinUvAuth` computed with
  `PinToken::authenticate`. Match the protocol to the token. The parameter
  is 16 bytes under v1 and 32 under v2. The authenticator checks the pairing.
- `credmgmt::enumerate_rps` and `enumerate_credentials` handle GetNext
  internally. No credentials on Begin yields an empty list. Credential
  enumeration takes an RP ID hash. The optional CanoKey metadata-only mode
  returns the algorithm ID instead of a public key.
- `config` operations require `Permissions::AUTHENTICATOR_CONFIG` and persist
  on the device. `toggle_always_uv` affects user verification.
  `set_min_pin_length` can force a PIN change and invalidate tokens.
  `enable_long_touch_for_reset_with_profile` checks for a sensor before
  authentication and applies to authenticatorReset only. There is no undo.
- `largeblob::read_array` and `write_array` handle fragmentation. Use
  `read_chunk` to resume manually. Supply a serialized array of 17–4096
  bytes including its 16-byte truncated SHA-256 integrity trailer.
  Writes require `Permissions::LARGE_BLOB_WRITE` when a PIN is set or
  alwaysUv is enabled.
  The device verifies integrity before replacing the previous array.
- To request hmac-secret support, set `MakeCredentialParams::hmac_secret`.
  Encrypted exchanges require
  `HmacSecretInput`, a key agreement session and one or two 32-byte salts.
  They work without a configured PIN. For hmac-secret-mc, include the
  declaration in the same request. For getAssertion, do not set `up: false`.
  Missing requested output returns `InvalidResponse`.

### U2F on older firmware

`ctap::u2f` uses plain ISO APDUs without a CTAP status byte. `check_only`
returns `Ok(true)` for 6985. Invalid handles and application mismatches
return errors. Validate the DER attestation certificate returned by
`register` in the application. On 3.1.x builds with U2F, alwaysUv hides
`U2F_V2` in GetInfo and disables registration and authentication while
leaving VERSION available. Some later 3.x builds omit U2F entirely.
On 4.0.x all U2F commands return 6D00. Use CTAP2.

## Batch

`batch(profile, Vec<BatchRequest>, options)` executes explicit requests under one
SELECT. Requests omit Access and exclude SELECT, probe and nested Batch.
Authentication is an explicit request; mutations require preceding management
authentication. PIN-always requires a VERIFY before each private operation.

A batch accepts 1..=128 requests. Aggregate semantic input uses max_input_bytes;
cumulative responses and retained payloads use max_total_response_bytes, including
decompressed certificates. Stop at the first error without rollback or replay.

`batch_progress(&operation)` exposes successful items while running, after failure,
and after completion. Request/conversation failure retains its index in BatchResults
and the original Error in Operation. SELECT failure has no request index/progress.
Cancelling an active operation discards progress; cancel after failure is a no-op.
Taking the result transfers ownership. Admin also exposes confirmed-write progress; other standalone operations expose no partial success.
Binding getters copy by index without introducing result handles.

## Errors and secrets

Errors retain kind, phase, raw status when present, credential reference and reported
retries. Interpret status in command context: SELECT NotFound differs from a missing
object. Management failures never invent PIN retries. Mutual cryptogram mismatch
returns DeviceAuthenticationFailed without a fabricated status word. Keep protocol,
binding and transport failures distinct; localization belongs to applications.

Redact secrets/APDUs from Debug and logs. `SecretBytes` zeroizes working storage,
including old allocations replaced during growth. Applications own transport/FFI
copies; immutable UI strings cannot promise erasure. Secret results remain owned
until take/drop and must not be logged.

## Bindings

`cnk_profile_device_kind`, `cnk_profile_capability` and
`cnk_profile_admin_feature_mask` query immutable snapshots. Capability queries
return separate `CNK_SUPPORT_*` and `CNK_EVIDENCE_*` codes.
`cnk_profile_with_medium`, `cnk_profile_with_available_features` and
`cnk_profile_with_applet_configuration` return independent handles. Release
each with `cnk_profile_free`.

Selected version/configuration probes do not invent a profile or authenticate.
RNG checks the live PIV version before bounded generation and owns zeroizing
output. Configuration projections use zero for disabled/unobserved IDs while raw
observations remain available. The C projection stays ten bytes. The C raw-result
getter exposes the full sixteen-byte 4.0.x map.
`cnk_piv_decapsulate_with_algorithm_new` and
`CNK_BATCH_DECAPSULATE_WITH_ALGORITHM` take the explicit ML-KEM algorithm.
Firmware/model/serial accessors read immutable
probe results. Empty-slot checks accept only explicit absence and never decode
an occupied key into permission to replace it.

Bootstrap PIV selection is available before a profile exists; it uses a fixed
AID and explicit Le without fabricating capability evidence.
Selected credential actions verify, log out, replace PIN/PUK, or unblock PIN
without another SELECT. Their owned inputs and encoded copies are zeroized;
callers retain transaction, credential-cache and uncertain-mutation responsibility.
The explicit legacy-byte constructors preserve the C consumer's 1..=8-byte raw
form, including FF. Default Rust credential constructors retain stricter policy.

`ManagementProtection` parses bounded ADMIN DATA and preserves stored flags.
Empty policy is distinct from malformed data; a blocked-PUK flag is a claim that
callers must verify against live retries. The PRINTED decoder requires exact
53/88/89 nesting and returns owned, zeroizing key bytes without authenticating
them. C callers use the same parsers with output atomicity and size-query rules.

Container names use `ContainerNameReference`: ordinary key slots or attestation
reference F9. This does not widen ordinary key-operation slots. Name reads and
writes use the same factories for standalone and caller-selected transactions.
Name clearing uses the five-byte F5 form without enabling 6C replay. The pure
C name validator supports caller-side preflight; UTF-16 validation stays in PIV.

The C ABI exposes only `cnk_profile_t` and `cnk_operation_t` opaque handles.
Rust callers use `Access::Existing` to omit SELECT and reuse the caller's live
card authorization; PIV and Admin both offer this Rust policy.
C callers set `CNK_PIV_USE_EXISTING` in operation options;
access descriptors must then be empty. Explicit credential and management-auth
operations still send their requested authentication, but omit SELECT. Other
applets and standalone probe/bootstrap/selected-only factories reject the flag.
NULL options select the applet by default. Read APIs with no C access
argument also honor this flag for public object and certificate reads.

Firmware authorizes each command. Hold one PC/SC transaction from SELECT through
authentication and dependent operations. If you share a profile across threads,
keep it live through factory construction. Each operation owns the profile data
and input descriptors it needs. Errors use caller-owned structs and results use
size queries and copies. Use `cnk_profile_piv_algorithm_from_wire` to convert a
wire ID to a C algorithm constant, including stored keys with disabled
4.0.x extensions.
`cnk_profile_piv_require_algorithm` checks observed PIV and semantic key support
locally, preserving Unsupported versus Unknown errors without authenticating or
retaining state. Factories still revalidate their complete operation policy.

- POD begins with struct_size; reject unknown input enums/flags. NULL options means
  defaults; explicit zero budgets are invalid. ABI stability is not frozen yet.
- Constructors initialize output handles to NULL and leave no partial handle on failure.
- Context mutation factories check the input-byte budget before copying object or
  certificate payloads. Selected and standalone streaming signing share the same
  input validation. `user_id` carries the SM2 identity (NULL/0 or 1..=32 bytes)
  or the ML-DSA context (0..=255 bytes) for the corresponding modes.
  Invalid inputs expose no operation and perform no I/O.
- NULL copy buffers query size. Short buffers update length without partial copying.
  Text has no NUL terminator. Getters never execute the operation.
- Probe profile transfer succeeds once and survives free(op). Other results are copied.
  free(NULL) is safe; non-NULL handles must be freed once with the matching function.
- Callers guarantee aligned live pointers, non-overlapping ranges, and no concurrent
  mutation/free. Catch unwindable panics; poisoned operations can only be freed.
  Dangling pointers and allocator/process aborts cannot be made recoverable.

CanoKey private RSA, ECDH/X25519 and ML-KEM operations may use every ordinary
asymmetric slot evidenced by the profile. PIV slot names do not impose host
key-usage policy; consumers such as PKCS#11/cardmod retain their own mapping and
operation admission rules. Algorithm/peer/ciphertext validation and card PIN
policy continue to apply, including on authentication and signature slots.

Raw-container PIV operations return the complete 53/7E read response and accept
one complete 53 container for writes. Malformed write containers and trailing
bytes fail before execution.

The C ABI builds the PIV, Admin, OATH and OpenPGP applet factories by
default; NDEF and CTAP have no C factories yet and remain Rust-only.
Embedders that set
`default-features = false, features = ["piv"]` get PIV and device-probe entry
points. Link against the default build to use other applet declarations in
the common header.
PIV is the baseline C ABI; these flags do not disable its factories.

## PIV capabilities and management-key protection

`cnk_profile_piv_capabilities` returns immutable algorithm/feature masks and message
limits from the same profile used by operation factories. Supported and unknown
masks are separate; a missing supported bit never licenses a caller to substitute
a raw configuration byte. Consumers may cache the profile with their own binding,
invalidation generation and TTL, but must resolve it before authentication.
Classic Ed25519 accepts at most 512 message bytes; streaming modes accept at most
65520 combined message/identity bytes. Host-only cryptography has its own limits.

`protection::pin_managed` / `cnk_piv_pin_managed_new` validates ADMIN DATA, checks
live PUK retries, reads PRINTED, resolves management metadata and authenticates
its recovered key in one transaction. Ordinary login requires zero PUK retries.
Supplying eight random entropy bytes explicitly requests finalization: authenticate
first, then exhaust PUK retries with at most 32 CHANGE commands and confirm zero.
A coincidentally successful guess switches to a provably wrong old PUK. The only
result is an owned, zeroized management key for the consumer's protected cache;
no USER/SO state is owned here. Failure does not undo card writes or retry loss.

`set_management_key` takes `update_protected` (`0/1` in C). Enabled mode checks
ADMIN DATA and requires readable, valid PRINTED before touching a protected key.
It replaces the key, authenticates the new key and updates PRINTED without SELECT.
These are separate durable writes. Failure after replacement requires the caller
to recover with its supplied new key and repair PRINTED; no rollback is claimed.
Batch's raw management-key replacement retains its explicit low-level semantics.

Attestation accepts the common selection policy (`select=false` in Rust,
`CNK_PIV_USE_EXISTING` in C); it does not authenticate or verify trust. SM2 agreement
responses accept definite BER length encodings, including the actual firmware's
non-minimal two-octet lengths for 128-byte secrets. Exact fields, point validity,
requested secret length and the common response/depth budgets remain enforced.

### PIV F9 signer

The dedicated F9 APIs require evidenced attestation support on 3.1.x/4.0.x.
`read_attestation_metadata` and `read_attestation_certificate` select PIV
and read F7/F9 and object 5FFF01 without authentication. Key and certificate
presence are independent. Both use the ordinary bounded metadata and
certificate-container decoders.

`generate_attestation_key` and `import_attestation_key` provision P-256
on 3.1.x and P-384 on 4.0.x under explicit management access. Use
`profile.piv_attestation_algorithm()?` before preparing the scalar. A
mismatch returns `InvalidArgument` before I/O. Both operations retain
the existing certificate. F9 is outside the ordinary `Slot` API.
On any attempted write, the caller owns
overwrite consent, cache invalidation and the certificate/trust binding.
