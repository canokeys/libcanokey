# libcanokey

libcanokey lets Rust and C applications use CanoKey over their own PC/SC, USB
or NFC connection. It builds command APDUs, handles chaining and parses card
responses. Your application sends each command and supplies the complete reply.

## Install

### Rust

Requires Rust 1.85 or later. Use the `canokey` package for all Rust APIs.
To use this checkout from another project, point Cargo at its Rust crate.

```sh
cargo add canokey --path /path/to/libcanokey/crates/canokey
```

Device probing, Admin, NDEF, compatibility rules and APDU/TLV codecs are
always available. The default features add `piv`, `openpgp`, `oath` and
`ctap` (including ClientPIN). To build with just the base and PIV, use
`--no-default-features --features piv`. Certificate inspection and
serialization are opt-in through `x509` and `serde`.

### C

Build from the repository root with Cargo. Include `canokey.h` and link
against `canokey_c` from `target/release`. The C ABI is experimental and
covers PIV, OpenPGP, OATH and Admin.
[Header](crates/canokey-c/include/canokey.h)

```sh
cargo build --release -p canokey-c --locked
```

Run the offline C probe with `bash scripts/run-c-example.sh` to see the
operation loop, buffer-size queries and handle cleanup.
[C probe](crates/canokey-c/examples/probe.c) · [PKCS#11 integration](docs/guides/pkcs11-integration.md)

## Exchange APDUs

Use one raw exchange per loop iteration. The response must include SW1/SW2.
Hold the connection exclusively from `start` through completion and leave
61xx continuation and 6Cxx handling to libcanokey.

```rust,ignore
use canokey::{probe_device, ConnectionMedium, ProbeOptions, Step};

// Direct CCID or WebUSB. Use Nfc for a contactless PC/SC reader.
let mut probe = probe_device(ProbeOptions::default())?.with_medium(ConnectionMedium::Usb)?;
let mut step = probe.start()?;
while step == Step::Exchange {
    let response = my_card_transmit(probe.command()?.as_bytes())?;
    step = probe.advance(&response)?;
}
let profile = probe.take_result()?;
```

The Admin probe identifies Dev, Canary, Nano and Air.
Check `profile.kind()` and `profile.capabilities()` for hardware,
or `profile.capability(key)` for operation support. Use
`ctap::for_profile(&profile, || ctap::get_info(Default::default()))?` for
link-aware FIDO selection and `ndef::read_message_with_profile` for NDEF.
See the [device compatibility matrix](docs/design/api-design.md#device-compatibility-matrix).

Refresh the profile after reconnecting or changing device configuration.
If an exchange fails, drain or isolate outstanding I/O before reusing the
connection. A failed write can still have changed the card.
[Runnable Rust probe](crates/canokey/examples/probe.rs) · [API contracts](docs/design/api-design.md)

## Applets

| Applet | Operations |
| --- | --- |
| PIV | PIN/PUK, management authentication, keys and certificates, signing, RSA decryption, key agreement, ML-KEM decapsulation and F9 attestation-signer management |
| FIDO2/CTAP | Authenticator info, credential creation, assertions, hmac-secret, ClientPIN, credential management, authenticator configuration, large blobs and U2F on older firmware |
| OpenPGP | Key generation/import, signing, deciphering, key agreement, password management and certificates |
| OATH | HOTP and TOTP credentials, calculation and touch slots |
| Admin | Device identity, PIN, NFC/NDEF configuration, PASS slots and applet resets |
| NDEF | Capability container and message reads/writes |

Applications decide certificate trust and validity.
[Certificate inspection](https://docs.rs/x509-info/0.1.1/)

## Upgrading to 0.3

Existing imports such as `canokey::piv` keep their paths.
If you used a standalone applet package, replace it with `canokey` and
import its module, for example `canokey::oath`. See the
[0.3 migration guide](docs/design/api-design.md#upgrading-to-03) for
low-level imports, CTAP parameters and feature selection.

## Firmware changelog

Use the [Admin firmware version](docs/design/api-design.md#profiles-and-probing)
from a fresh probe to select compatibility rules. Check CTAP `get_info` and
the PIV algorithm map before choosing algorithms. Builds with the same
version can differ.

### Firmware 4.0.x

The following changes apply to 4.0.0 compared with the 3.1.2 release.

**Breaking changes**

- **U2F** was removed. Legacy commands return `6D00`. Arrange another
  sign-in method for U2F-only accounts before switching devices. Credential
  IDs shrank from 70 to 34 bytes. Store them as opaque bytes. Older resident
  storage layouts require fresh provisioning.
- **PIV** expanded the [algorithm map](docs/design/api-design.md#firmware-and-piv-discovery)
  from 10 to 16 bytes. Default IDs `E2` and `E3` changed meaning. ML-KEM
  ciphertext moved from tag `81` to `86`. PIV reset restores the default map.
- **FIDO2 SM2** now defaults to `-65537` for both curve and algorithm.
  Check existing configurations before reuse. The 3.0.x algorithm ID
  `-48` now belongs to ML-DSA-44.
- **PIV authentication** requires 6–8 ASCII digits for the PIN and limits
  PIN retries to 10. The PUK still allows 15 retries and accepts eight
  arbitrary bytes. The last incorrect PIN returns `63C0`. Submitting a PIN
  after blocking returns `6983`.
- **Attestation** now uses P-384 for both FIDO2 packed attestation and the
  PIV F9 signer. Provision each separately. PIV rejects ordinary private
  operations on F9 with `6A86`.
- **OATH PUT** now replaces a same-name credential, including its counter and
  properties. On 3.x it returned `6985`. Check names before PUT.
  Replacement clears PASS bindings first, even if the subsequent write
  fails. Bind replacement HOTP credentials again with `SetDefault`.
  Increasing TOTP rejects equal or lower challenges with `6982`, including
  during `CalculateAll`. On 3.x the same challenge could be used again.

**Added and changed**

- PIV and OATH report compatibility version 6.1.0. CTAP reports firmware 400.
- FIDO2 provides 100 logical resident slots, subject to available storage.
  Check [reset transports](docs/design/api-design.md#authenticator-reset)
  separately. Canary accepts CTAP reset over USB only. Air uses NFC.
  The PIN/UV token idle timeout on NFC dropped from 30 to 19.8 seconds.
- FIDO2, PIV and OpenPGP added Ed448. PIV and OpenPGP also added X448.
  FIDO2 and PIV added ML-DSA-44 and ML-DSA-87. PIV added ML-KEM-512 and
  ML-KEM-1024.
- PIV touch policies and OpenPGP UIF on NFC require a live tap within
  15 seconds of power-on. Air supports PIV touch policies but lacks
  OpenPGP UIF and PASS. See the [device matrix](docs/design/api-design.md#device-compatibility-matrix).
- Classic PIV EdDSA accepts up to 544 message bytes, up from 512 for Ed25519.
  ML-DSA now accepts a context or a 64-byte external message representative.

**Algorithm selection on 4.0.0**

| Algorithm | Applet | How to select it |
| --- | --- | --- |
| ML-DSA-44/65/87 | FIDO2 | Use COSE `-48`/`-49`/`-50` when listed by `getInfo` |
| ML-DSA-44/65/87 | PIV | Use `sign_streaming` in Rust or `cnk_piv_sign_streaming_new` with a `CNK_STREAM_MLDSA*` mode in C |
| ML-KEM-512/768/1024 | PIV | Use `decapsulate_with_algorithm` in Rust or `cnk_piv_decapsulate_with_algorithm_new` in C |
| Ed448 | FIDO2, PIV, OpenPGP | COSE `-53` in FIDO2, or select Ed448 for signing in PIV and OpenPGP |
| X448 | PIV, OpenPGP | Select X448 for key agreement |
| ES384 | FIDO2 | Use COSE `-35` when listed by `getInfo`. ESP384 (`-51`) resolves to ES384 |
| SM2 | FIDO2 | Read the [configured curve and algorithm IDs](docs/design/api-design.md#admin) before registration |

PIV operations using extension algorithms require enabled IDs. On 4.0.x,
metadata and directory reads can identify stored keys from a valid 16-byte
map even when extensions are disabled. Standard PIV IDs remain available.

The library selects the matching APDUs for ML-DSA-65 and ML-KEM-768 on
3.1.x and 4.0.x. All ML-KEM sets return a 32-byte shared secret.
See [PIV key and response sizes](docs/design/api-design.md#authentication-and-piv-values).

### Firmware 3.1.x

- **3.1.2** changed the direct USB FIDO AID to `F043414E4F464944`. NFC
  retains `A0000006472F0001`, also used on USB through 3.1.1.
  [Selection and fallback](docs/design/api-design.md#selection-and-transport)
- **3.1.2 variants** differ in FIDO support. The release supports U2F and omits
  ES384. The `3.1.2-fido` build limits credentials to ES256 and Ed25519.
  Later 3.x builds reporting 3.1.2 can offer ES384 and omit U2F.
- **FIDO2** added CTAP 2.3, ML-DSA-65, `alwaysUv`, configurable minimum PIN
  length, long-touch reset, `hmac-secret-mc` and `thirdPartyPayment`.
  The credential list limit rose from 8 to 16. Remaining resident capacity
  depends on available space and reusable records.
- **PIV** switched management authentication from 3DES to AES-192, retained
  authorization across repeated SELECT and added short command chaining
  for GENERAL AUTHENTICATE. Public algorithm discovery, slots `84`–`95`,
  the metadata directory, container names, key move/delete, configurable
  retry limits and P-256 F9 attestation became available.
- **PIV algorithms** added P-521, ML-DSA-65, ML-KEM-768, randomized Ed25519,
  SM2 message signing and SM2 key agreement. SM2 signatures changed from
  DER to fixed-width `r || s`.
- **OpenPGP** added P-521 and retry configuration. Its algorithm list
  dropped SM2.
- **Admin** added public configuration and flash reads, per-applet usage
  and interface switches. CTAP SM2 configuration changed to two signed
  big-endian identifiers.
- **PASS and OATH** added keyboard layout mapping and OATH commands for
  reading the device serial and requesting a PASS HMAC-SHA1 response.
  PIV and OATH both report compatibility version 6.0.0.

### Firmware 3.0.x

- **3.0.3** fixed the PIV Ed25519 input length regression in 3.0.2 and
  wrapped OpenPGP algorithm information in `FA`.
- **3.0.2** added left padding for short OpenPGP ECDSA digests.
  PIV Ed25519 on this release signs exactly 32 bytes. The library rejects
  other lengths before sending any command.
- **3.0.1** fixed missing OATH pagination entries and a PIV Ed25519 signing
  defect. Reading NFC status no longer required the Admin PIN.
- **3.0.0** introduced the seven-byte PIV algorithm map, two PASS slots,
  OATH slot binding and Admin CTAP reset. PIV reports 5.7.0 and OATH
  reports 6.0.0. FIDO2 supports CTAP 2.1, U2F and up to 64 resident credentials.

## Run an example

The examples use offline responses from a simulated CanoKey Canary running
4.0.0. They require no device. To connect a real card, replace the transcript
lookup in the [shared driver](crates/canokey/examples/support/mod.rs) with
your transport call and supply your own credentials and fresh randomness.

```sh
cargo run -p canokey --example probe --locked
cargo run -p canokey --example read_certificate --locked
cargo run -p canokey --example decapsulate --locked
```

[All Rust examples](crates/canokey/examples)

Licensed under [Apache-2.0](LICENSE).
