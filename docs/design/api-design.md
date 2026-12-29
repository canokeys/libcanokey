# API contracts

[README](../../README.md) lists implemented features and examples. Rustdoc and the
[experimental C header](../../crates/canokey-c/include/canokey.h) define signatures.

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

Capabilities distinguish Supported, Unsupported and Unknown; evidence distinguishes
Observed, HardwareMatrix, FirmwareMatrix and LatestKnownFallback. Hardware and
firmware rules live in compat.
Observed IDs override fallback names; 3.1+ IDs colliding with AES management (0A)
or randomized Ed25519 (FF) remain raw observations and cannot authorize extension
operations. Writes require evidenced mappings. An explicit compatibility option
for classic signing and RSA decryption is described below. Required failures and
malformed responses propagate. Only
recognized optional unsupported statuses downgrade; authentication-required discovery
remains unknown with a warning. Unknown firmware text stays observable.

Probe changes applets and must not interrupt authentication. Reconnect requires a
new profile. Configuration changes or uncertain writes invalidate relevant profile
observations; ordinary key/certificate changes invalidate application caches.
`MutationResult::profile_effect` does not refresh either cache automatically.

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
never identify a model. No additional discovery APDU is sent. The extensible
family and hardware types leave room for future product identifiers and
capability descriptors. Current enum values have no wire meaning.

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

Firmware sources for these compatibility rules and map layouts are available
in the firmware catalog and applet references.
[USB/IP firmware catalog](https://github.com/canokeys/canokey-usbip/blob/6fdf8e86e4af91906abec310e942eb99c2f439a6/compat/config/firmwares.yaml)
· [3.1.x PIV transcripts](https://github.com/canokeys/canokey-core/blob/9b1f97246c9d31d3b171db2470c7234f061f130f/test/test_piv.c)
· [4.0.x PIV](https://github.com/canokeys/canokey-core/blob/026d0cdcba291679a5b6a251a465ff8fe6c60a63/docs/applets/piv.md)
· [4.0.x FIDO](https://github.com/canokeys/canokey-core/blob/026d0cdcba291679a5b6a251a465ff8fe6c60a63/docs/applets/ctap.md)
· [4.0.x OpenPGP](https://github.com/canokeys/canokey-core/blob/026d0cdcba291679a5b6a251a465ff8fe6c60a63/docs/applets/openpgp.md)

PIV EE configuration reads start at 3.0. On 3.0.x an unauthenticated read
fails with `SecurityStatusNotSatisfied` at construction. Supply `Management`,
`PinAndManagement` or a caller-authenticated `Existing` transaction.
On 3.1.x and 4.0.x, reads are public and writes require management authorization.

Firmware 3.1.x uses a ten-byte EE map with default IDs E2 for ML-DSA-65 and
E3 for ML-KEM-768. The 4.0.x map contains sixteen bytes in this order: enable,
Ed25519, RSA-3072, RSA-4096, X25519, secp256k1, P-521, SM2, ML-DSA-65,
ML-KEM-768, ML-DSA-44, ML-KEM-512, Ed448, X448, ML-DSA-87 and ML-KEM-1024.
Its defaults are `01 E0 05 16 E1 53 15 54 E3 E6 E2 E5 E8 E9 E4 E7`.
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
Historical firmware retains its original resolution rules.
4.0.x PIV commands use short APDUs, with chaining for permitted long inputs.

After an acknowledged
2.x Admin 40/07 write, callers may create a new immutable snapshot using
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
| `Pin` / `Puk` | Own 6..8 bytes excluding FF; pad to eight bytes on wire |
| `PinStatus` | Verification/retry fields may be unknown; query 63Cx is data, submitted-PIN 63Cx is failure |
| `ObjectData` | Normalized container value; proven legacy exceptions remain narrow |
| `Certificate` | Unwrapped payload and original compression flag; no X.509 syntax/trust validation |
| `Metadata` | Key/PIN/PUK/management observations; optional fields and Known/Unknown(raw) enums; unknown values cannot build commands |
| `PublicKey` | RSA unsigned big-endian n/e, uncompressed SEC1 points, raw Ed/X/ML bytes; pure SPKI conversion without mathematical key validation |
| `PrivateKeyMaterial` | Checked fixed-width scalars or typed seeds/CRT components; RSA consistency and implicit exponent 65537 remain caller responsibilities |
| `Signature` | Algorithm and explicit encoding; original card bytes, with pure EC DER/P1363 conversions |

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
returns in field 82. The three signature widths are 2420, 3309 and 4627 bytes.
Randomized Ed25519 and Ed448 use selector FF. Classic Ed448 takes up to
544 message bytes and both Ed448 modes return a 114-byte signature.
SM2 accepts an optional 1..32 byte identity and always starts a chain.
Firmware TLV lengths bound the body to 65535 bytes in addition to host budgets.

ML-DSA imports use tag 09 with a 32-byte seed. ML-KEM imports use tag 0A
with a 64-byte `d || z` seed. Generation and metadata use raw public keys
under 86 for 3.1.x and under 87 (ML-DSA) or 88 (ML-KEM) for 4.0.x.
Ed448 and X448 import under 06, using a 57-byte seed or a 56-byte
little-endian scalar respectively. Their raw public keys use 86.

RSA decrypt returns a raw modulus-sized block without unpadding. ECDH checks
uncompressed peer points using RustCrypto. X25519 and X448 take 32 or 56
RFC 7748 bytes under tag 85 and reject all-zero results.
`decapsulate_with_algorithm` and `BatchRequest::DecapsulateWithAlgorithm`
select ML-KEM-512, -768 or -1024 with 768, 1088 or 1568 ciphertext bytes.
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
to firmware defaults; attempted writes invalidate credential caches, even on failure.
Batch requires an immediately preceding explicit VERIFY and discards assumed
management authorization afterward. Algorithm-configuration writes must end a Batch
and require reprobe. `reset_piv` never exhausts retries itself; firmware requires both
credentials already blocked. Attestation returns DER without trust verification.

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
identifiers. Both series reserve curves 0–8 and 256–259 and COSE algorithms
`-7`, `-8` and `-49`. Firmware 4.0.x additionally reserves `-9`, `-19`, `-35`,
`-48`, `-50`, `-51` and `-53`. `ConfigureSm2` uses
`DeviceProfile::validate_ctap_sm2_ids` to reject reserved input with
`InvalidArgument` before SELECT or VERIFY. It checks the merged pair after
the read and before any write. An explicit replacement can repair an old ID.

Keyboard map commands on these series require PASS hardware and
Admin authorization for reads and writes. INS 46 uses P1 zero and P2 zero
for the layout or one for the 256-byte table. INS 45 chains the 256-byte
write with the layout ID in P2. Air rejects physical touch policies for OATH,
OpenPGP and PIV and rejects LED controls. Ordinary credential use remains
subject to the card's own presence policy.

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

3.0.x CTAP SM2 reads return `LegacySm2Configuration`: one enable flag and eight
uninterpreted native-layout identifier bytes. `WriteLegacySm2` copies this explicit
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

Certificates select their occurrence after PW3 verification and immediately before
GET/PUT. Partial certificate/import/password/reset writes are never rolled back;
callers invalidate affected caches even on uncertain completion. Retry reset restores
PW1/PW3 defaults; Terminate and Activate are separate explicit operations. Fingerprints
and timestamps are caller-supplied writes. DO parsers preserve unknown values without
identity/trust validation. Current firmware has no KDF DO/configuration implementation.

### Historical OpenPGP formats

Actual firmware selects 65/6E/7A contents before 2.0 and wrapped objects from 2.0. Algorithm information
is absent before 1.6.1, bare until 3.1, then wrapped in FA. `ReadData` preserves
wire bytes; `parse_with_profile` and `data_object_contents` interpret these layouts
without guessing. OpenPGP uses explicit definite BER parsing, including firmware's
fixed-width lengths; other TLV readers keep their strict default.

Key operations read current attributes in 6E even when FA is unavailable.
Advertisements and configured attributes do not authorize every operation:
pre-2.0 RSA generation accepts only 2048 bits, P-521 requires 3.1, and digests
shorter than the curve width require 3.1. UIF starts at 1.5.2; retry reset at 3.1.
Old Ed/X public-key responses have one extraneous trailing byte until 1.6.1;
only that exact evidenced layout is normalized. On 1.3, short-Weierstrass ECDH
returns a point; Derive extracts its fixed-width X coordinate as the shared secret.
Neither normalization validates a peer or applies an OpenPGP KDF. X25519 import
bytes remain caller-supplied firmware bytes; the library never reverses them.

Final historical APDUs use explicit Le. Certificate occurrences remain sig=0,
dec=1, aut=2. Only explicit Activate accepts empty SELECT status 6285 and proceeds
to 44; unrelated requests preserve the failure.

## NDEF

Prefer `ndef::read_capability_with_profile`, `read_message_with_profile` and
`write_message_with_profile`. These reject Dev, Nano and observed disabled
NDEF before SELECT. The original profile-free forms remain available.
The applet (AID D2 76 00 00 85 01
01) stores one message in a Type 4 Tag style data file: bytes [0..2) hold the
big-endian message length (NLEN), followed by NLEN message bytes. Operations
select the applet, then select files by ID: the 15-byte capability container
(CC, file 0xE103) and the NDEF data file selected by the ID the CC advertises
(the Type 4 Tag CC declares the file). Reads and writes use
explicit-offset READ/UPDATE BINARY in chunks of at most 240 bytes, negotiated
down to the caller's exchange budgets, so no APDU chaining or extended lengths
are required. `ndef::MAX_MESSAGE_LENGTH` is the firmware hard maximum of 1022
bytes; `read_message` rejects an NLEN above the CC-declared maximum before any
allocation or message read.

The CC parses into `NdefCapability`: the advertised NDEF file ID, the maximum
storable message length (CC file size minus two, clamped to 1022) and a
read-only flag taken from the CC write-access byte. `write_message` copies the
message at construction (into a zeroizing buffer, like the read path), reads
the CC before touching the data file, and fails before any UPDATE when the CC
marks the file read-only (SecurityStatusNotSatisfied, the status a firmware
write would produce) or advertises a maximum below the message length
(LimitExceeded). It then writes a zero NLEN first, then the message chunks,
then the real NLEN: an interrupted write leaves the file with NLEN zero
instead of a stale length pointing at a partially updated message. A device
that still rejects the UPDATE with 6982 maps to SecurityStatusNotSatisfied.
This mutates device state, and a mid-write I/O failure may leave the message
cleared; neither is replayed automatically.

6A82 maps to UnsupportedDevice only on applet SELECT (the NDEF applet disabled
in device configuration is indistinguishable from absent) and to NotFound on
the CC/NDEF file selects. 6985 maps to ConditionsNotSatisfied. Malformed CCs,
short or oversized NLEN values and short chunks fail as InvalidResponse in the
Parsing phase, never as panics. The owned message is zeroized and redacted from
Debug.

## CTAP

The CTAP crate implements the ISO 7816 transport envelope of CTAP/FIDO2 and,
on top of it, a typed CTAP2 client layer; WebAuthn ceremonies remain
host-side. At the envelope level the caller supplies the complete raw CTAP
message (first byte the CTAP command) and interprets the returned payload.
Use `ctap::for_profile(&profile, || ctap::get_info(Default::default()))?`
to check WebAuthn access before construction and apply the profile's link.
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
This follows [canokey-core PR #190](https://github.com/canokeys/canokey-core/pull/190).
After successful selection the operation sends the message;
`ctap::transceive_selected` sends the wrapped command without SELECT for a
caller-owned selected context; `ctap::select_application` performs selection
only. `ctap::command::{select, select_standard, msg}` are raw logical-command builders without
status mapping for composition in other conversations.

A CTAP message is wrapped as `80 10 00 00 <Lc> <message>` with no Le. Messages
up to 255 bytes use short Lc; longer messages use the extended three-byte Lc
when the caller's options permit extended encoding, otherwise command chaining
with CLA bit 0x10. Responses arriving with 61xx are reassembled through GET
RESPONSE `80 C0 00 00 <SW2>` (`Continuation::Iso7816 { cla: 0x80 }`) until a
terminal status word; the firmware has no 6C wrong-Le correction path. A
successful response is one CTAP status byte (0x00 CTAP1_ERR_SUCCESS) followed
by the payload, concatenated across continuation fragments.
`CtapResponse::status` exposes non-success CTAP codes raw rather than mapping
them to transport errors. The payload is zeroized and redacted from Debug.

6A82 on the final SELECT maps to UnsupportedDevice, 6985 to ConditionsNotSatisfied and
6D00 to UnsupportedFeature; other status words remain UnexpectedStatusWord with
the raw value. A successful status word with an empty response body (no CTAP
status byte) fails as InvalidResponse in the Parsing phase. An empty message
fails construction with InvalidArgument before any I/O.

Use `ctap::ctap2` for `get_info`, `make_credential`, `get_assertion`,
`get_next_assertion`, `reset` and `selection`. These operations perform their
own FIDO selection. Hold the connection exclusively across an assertion
sequence. Use the returned `AuthenticatorInfo`
to choose supported options and algorithms. The raw getInfo map is also
available. Firmware 4.0.x can advertise ES384, Ed448 and all three ML-DSA sets.
Use CTAP2 on 4.0.x, where U2F commands return 6D00.

Every RP ID supplied to `make_credential`, `get_assertion`,
`get_pin_token_with_permissions` or `set_min_pin_length` must contain 1–254
UTF-8 bytes (`ctap::MAX_RP_ID_LEN`). Invalid lengths return `InvalidArgument`
during construction. Credential management takes a fixed-size RP ID hash.

`cbor` implements the strict canonical CBOR CTAP2 authenticators speak:
definite-length items only, shortest-form integers and lengths, no tags, at
most 64 nesting levels, duplicate map keys rejected and no trailing bytes. The canonical
encoder is security-relevant because pinUvAuthParam HMACs cover its exact
output; byte-string contents are redacted from Debug. `cose` parses and
encodes COSE public keys (ES256 -7/-9, ES384 -35, Ed25519 -8/-19, Ed448 -53, ML-DSA-44/65/87
-48/-49/-50 per RFC 9964, ECDH-ES+HKDF-256 -25 for key agreement), rejects
maps carrying private-key labels and preserves unknown algorithms as their
original CBOR map. `authdata` parses authenticatorData (flags UP/UV/BE/BS/
AT/ED, attested credential data, extensions kept as raw CBOR) under explicit
length bounds, with the BS flag implying BE.

A non-success CTAP status byte is classified into a typed error kind in the
Command phase: PIN_INVALID/PIN_POLICY_VIOLATION to InvalidPin,
PIN_BLOCKED/PIN_AUTH_BLOCKED to PinBlocked, PIN_AUTH_INVALID to
AuthenticationFailed, PIN_NOT_SET/PUAT_REQUIRED to
SecurityStatusNotSatisfied, NO_CREDENTIALS/INVALID_CREDENTIAL to NotFound,
UNSUPPORTED_ALGORITHM to UnsupportedAlgorithm, and further codes to
ConditionsNotSatisfied, UnsupportedFeature, LimitExceeded or
ProtocolViolation as their semantics dictate. Statuses without a specific
kind, including the extension (0xE0..0xEF) and vendor (0xF0..0xFF) ranges,
fall back to UnexpectedStatusWord. In every case the raw CTAP status byte is
preserved in `Error::application_status`: for CTAP-level failures that field
carries the CTAP status byte, while `Error::status_word` is reserved for
ISO 7816 status words and stays unset. The convention is stated in the crate
documentation and in `ctap::status`, whose
`CtapErrorCode` types the full CTAP1/CTAP2 status table.

`make_credential` and `get_assertion` accept the caller's parameters as
owned values; the caller computes pinUvAuthParam with
`PinToken::authenticate` and passes it as `PinUvAuth` (the CTAP2 widths are
16 bytes under protocol v1 and 32 under v2; construction accepts either
width for any protocol and a mismatch is rejected card-side); the library
never authenticates implicitly.
Enterprise attestation is accepted as a parameter; the firmware may reject
it. Attestation statements are retained as the raw decoded CBOR map: no
certificate trust, identity or attestation policy is enforced. What remains host-side is
WebAuthn ceremony logic: clientDataJSON construction, origin and rpId
policy, attestation trust decisions and assertion signature verification.

With the `clientpin` feature (default on canokey-ctap, opt-in via
`canokey/clientpin` on the facade), `ctap::pin` implements ClientPIN
protocols 1 and 2: `get_key_agreement` takes a caller-supplied 32-byte
ephemeral P-256 scalar and validates the authenticator's peer key as a P-256
ECDH-ES+HKDF-256 COSE key; `get_pin_retries`; `set_pin`/`change_pin` with
the 64-byte zero-padded PIN encoding, `get_pin_token` (legacy subcommand 0x05,
which CanoKey restricts to makeCredential/getAssertion permissions) and
`get_pin_token_with_permissions` (0x09 with a `Permissions` bitfield).
All plaintext PIN inputs, including the old and new PIN on change, require
valid UTF-8, at least four Unicode code points, at most 63 bytes and no NUL.
Construction returns `InvalidPin` for violations. Only the encoder adds trailing
zero padding.

Protocol v1 derives the shared secret as SHA-256 of the ECDH X coordinate,
encrypts under a zero IV and truncates pinUvAuthParam HMACs to 16 bytes;
protocol v2 derives HKDF-SHA-256 HMAC/AES halves, encrypts under a fresh
caller-supplied 16-byte IV and uses full 32-byte HMACs. The module never
generates randomness: ephemeral scalars and v2 IVs are caller-supplied.
PINs, shared secrets and pinUvAuthTokens are redacted from Debug and
zeroized.

Also behind `clientpin`, `ctap::credmgmt` implements
authenticatorCredentialManagement: `get_creds_metadata`, `enumerate_rps` and
`enumerate_credentials` run their Begin/GetNext loops inside the operation,
bounded by the authenticator-reported total and by the operation's exchange
budget, with a 0x2E NO_CREDENTIALS status on Begin yielding an empty vector
rather than an error; `delete_credential` and `update_user_information`
complete the set. The CanoKey vendor metadata-only mode (subCommandParams
key 0x80, returning the raw COSE algorithm identifier under response key
0x80 instead of the public key) is caller opt-in; the legacy preview command
0x41 is never emitted.

Also behind `clientpin`, `ctap::config` implements authenticatorConfig (0x0D):
`toggle_always_uv`, `set_min_pin_length` (subCommandParams keys 1
newMinPINLength, 2 minPinLengthRPIDs, 3 forcePinChange, following the CTAP 2.1
numbering) and `enable_long_touch_for_reset`. Every request carries
pinUvAuthProtocol and pinUvAuthParam computed over
`0xFF * 32 || 0x0D || subCommand || cbor(subCommandParams)` — the MAC input
ends after the subcommand byte when no parameters are sent — with a
pinUvAuthToken holding `Permissions::AUTHENTICATOR_CONFIG`; a successful
response must have an empty payload. Construction requires a minimum PIN
length in `4..=63` and at most four RP IDs. Out-of-range values return
`InvalidArgument` before token authentication. The device enforces its
currently configured minimum.
All three subcommands are persistent configuration changes. Enabling alwaysUv
requires user verification on CTAP2 and disables U2F registration and
authentication on 3.1.x. Use `enable_long_touch_for_reset_with_profile` to
reject hardware without physical touch before computing token authentication.
The persistent long-touch setting applies to authenticatorReset only.
Timing and NFC behavior vary by firmware. There is no undo subcommand.

`ctap::largeblob` (also `clientpin`) implements authenticatorLargeBlobs
(0x0C). `read_array` owns the fragmentation of the serialized large-blob
array, requesting chunks of at most `DEFAULT_MAX_FRAGMENT_LENGTH` (1024)
clamped so one fragment fits a single physical response under
`max_response_bytes` (a 16-byte margin), accumulating at most
`MAX_LARGE_BLOB_ARRAY_BYTES` (4096) bytes within the exchange budget;
`read_chunk` is the single-shot read for callers implementing their own
resume logic. `write_array` takes the complete serialized array (17..=4096
bytes: the contents plus the caller-owned 16-byte truncated SHA-256 integrity
trailer, whose construction stays the caller's responsibility), fragments it
with `length` on the first fragment only and MACs each fragment over
`0xFF * 32 || 0x0C00 || uint32LittleEndian(offset) || SHA-256(fragment)` with
a token holding `Permissions::LARGE_BLOB_WRITE` (0x10); a device without a
PIN needs no token (pass `None`, and the firmware ignores any keys 5/6).
Firmware semantics: a fragment at a wrong offset fails with
CTAP1_ERR_INVALID_SEQ (0x04), and the integrity trailer is verified at commit
(mismatch 0x3D INTEGRITY_FAILURE), atomically replacing the previous array.
The library transports the array verbatim; parsing its contents is the
caller's.

`ctap::u2f` (no feature gate) sends the raw CTAP1/U2F commands the FIDO2
applet dispatches on plain CLA-00 APDUs: `register` (INS 0x01),
`authenticate` (INS 0x02 with `CONTROL_ENFORCE_USER_PRESENCE_AND_SIGN` 0x03;
`CONTROL_DONT_ENFORCE_USER_PRESENCE` 0x08 is exposed as a constant),
`check_only` (INS 0x02 with `CONTROL_CHECK_ONLY` 0x07) and `version` (INS
0x03, answering exactly `U2F_V2`). These are not `80 10`-wrapped CTAP
messages and their responses carry no CTAP status byte, so status
classification uses the ISO layer. `check_only` maps 6985 to `Ok(true)` by
design (the one case where 6985 is not an error), an invalid handle or app-ID
mismatch fails with 6A80 as an error rather than `Ok(false)`, and a success
status fails as InvalidResponse. With alwaysUv enabled the firmware answers
REGISTER and AUTHENTICATE with 6D00 (UnsupportedFeature); VERSION still
answers on 3.1.x. The registration returns the original DER attestation
certificate for the caller to validate.

`ctap::hmacsecret` implements the hmac-secret extension. The makeCredential
declaration (`MakeCredentialParams::hmac_secret`, a boolean both ways,
reported by `MakeCredentialResponse::hmac_secret_supported`) is
dependency-free and lives in `ctap2`. The encrypted salt exchange is prepared
by `HmacSecretInput::new(&PinSession, HmacSecretSalts, iv)` behind
`clientpin`, reusing the pin/UV protocol encapsulation: `saltEnc` encrypts
one 32-byte salt or two concatenated salts (zero IV and same length under
protocol v1; a caller-supplied fresh 16-byte IV, prefixed to the ciphertext,
under v2) and `saltAuth` is the protocol HMAC over `saltEnc` (16 bytes under
v1, 32 under v2). Key agreement is PIN-independent: the exchange does not
require a PIN to be set on the device. GetAssertion
(`GetAssertionParams::hmac_secret`) and the CanoKey vendor hmac-secret-mc
makeCredential variant — which additionally requires the plain declaration in
the same map, enforced before any I/O — report their decrypted 32/64-byte
outputs as `GetAssertionResponse::hmac_secret` and
`MakeCredentialResponse::hmac_secret_mc`, read from the authData ED
extensions under the respective keys. A requested exchange whose output is
missing from the response fails as InvalidResponse rather than a silent
`None`. The firmware rejects combining the getAssertion exchange with
`up: false`.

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
each with `cnk_profile_free`. Existing option and request layouts are unchanged.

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
under explicit management access and preserve the existing certificate. F9
is outside the ordinary `Slot` API. On any attempted write, the caller owns
overwrite consent, cache invalidation and the certificate/trust binding.
