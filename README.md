# libcanokey

libcanokey lets Rust and C applications use CanoKey over their own PC/SC, USB
or NFC connection. It builds command APDUs, handles chaining and parses card
responses. Your application sends each command and supplies the complete reply.

## Install

### Rust

Requires Rust 1.85 or later. Add the `canokey` crate for device probing and
the PIV, FIDO2, OpenPGP, OATH, Admin and NDEF APIs.

```sh
cargo add canokey@0.1.8
```

### C

Build from the release source with Cargo. Include `canokey.h` and link
against `canokey_c` from `target/release`. The C ABI is experimental and
covers PIV, OpenPGP, OATH and Admin. [Release source](https://github.com/canokeys/libcanokey/releases/tag/v0.1.8)
· [Header](crates/canokey-c/include/canokey.h)

```sh
cargo build --release -p canokey-c --locked
```

Run the offline C probe with `bash scripts/run-c-example.sh` to see the
operation loop, buffer-size queries and handle cleanup.
[C probe](crates/canokey-c/examples/probe.c) · [PKCS#11 integration](docs/guides/pkcs11-integration.md)

## Exchange APDUs

This example uses the workspace API. For the new device queries and link
selection, depend on the local `crates/canokey` path until the next release.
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

The workspace API identifies Dev, Canary, Nano and Air from the existing
Admin probe. Check `profile.kind()` and `profile.capabilities()` for hardware,
or `profile.capability(key)` for operation support. Use
`ctap::for_profile(&profile, || ctap::get_info(Default::default()))?` for
link-aware FIDO selection and `ndef::read_message_with_profile` for NDEF.
See the [device compatibility matrix](docs/design/api-design.md#device-compatibility-matrix).

Refresh the profile after reconnecting or changing device configuration.
If an exchange fails, drain or isolate outstanding I/O before reusing the connection. A failed write
can still have changed the card.
[Runnable Rust probe](crates/canokey/examples/probe.rs) · [API contracts](docs/design/api-design.md)

## Applets

| Applet | Operations |
| --- | --- |
| PIV | PIN/PUK, management authentication, keys and certificates, signing, RSA decryption, key agreement, ML-KEM decapsulation and F9 attestation-signer management |
| FIDO2/CTAP | Authenticator info, credential creation, assertions, hmac-secret and U2F on older firmware. The `clientpin` feature adds ClientPIN, credential management, authenticator configuration and large blobs |
| OpenPGP | Key generation/import, signing, deciphering, key agreement, password management and certificates |
| OATH | HOTP and TOTP credentials, calculation and touch slots |
| Admin | Device identity, PIN, NFC/NDEF configuration, PASS slots and applet resets |
| NDEF | Capability container and message reads/writes |

Enable `x509` to inspect certificates or `serde` to serialize the inspection
results. Certificate trust and validity checks belong to the application.
[Rust API](https://docs.rs/canokey/0.1.8/canokey/) · [Certificate inspection](https://docs.rs/x509-info/0.1.1/)

## Firmware 4.0.x

| Algorithm | Applet | How to select it |
| --- | --- | --- |
| ML-DSA-44/65/87 | FIDO2 | Use COSE `-48`/`-49`/`-50` when listed by `getInfo` |
| ML-DSA-44/65/87 | PIV | Use `sign_streaming` in Rust or `cnk_piv_sign_streaming_new` with a `CNK_STREAM_MLDSA*` mode in C |
| ML-KEM-512/768/1024 | PIV | Use `decapsulate_with_algorithm` in Rust or `cnk_piv_decapsulate_with_algorithm_new` in C |
| Ed448 | FIDO2, PIV, OpenPGP | COSE `-53` in FIDO2, or select Ed448 for signing in PIV and OpenPGP |
| X448 | PIV, OpenPGP | Select X448 for key agreement |
| ES384 | FIDO2 | Use COSE `-35` when listed by `getInfo` |

PIV uses the enabled IDs reported by the device. The existing ML-DSA-65
signing and ML-KEM-768 decapsulation calls select the matching APDUs on
3.1.x and 4.0.x. ML-KEM ciphertext lengths are 768, 1088 and 1568 bytes
respectively, and every set returns a 32-byte shared secret.
[Firmware compatibility](docs/design/api-design.md#profiles-and-probing)

FIDO on 4.0.x uses CTAP2. Its U2F commands return `6D00`.

## Run an example

These examples use offline card responses. Pick one for your integration.

```sh
cargo run -p canokey --example probe --locked
cargo run -p canokey --example read_certificate --locked
cargo run -p canokey --example decapsulate --locked
```

[All Rust examples](crates/canokey/examples)

Licensed under [Apache-2.0](LICENSE).
