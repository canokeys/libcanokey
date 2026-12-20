# canokey-ctap

CTAP/FIDO2 client for [CanoKey](https://canokeys.org) devices: the ISO 7816
transport envelope (FIDO2 selection, `80 10` message wrap, `80 C0` continuation)
plus typed CTAP2 building blocks — strict canonical CBOR, COSE keys,
authenticatorData parsing, getInfo/makeCredential/getAssertion/reset/selection,
and raw CTAP1/U2F commands for older firmware. Use CTAP2 on 4.0.x, where
U2F commands return `6D00`. Read `getInfo` before selecting ES384, Ed448,
or ML-DSA-44/65/87.

Use `for_profile(&profile, || get_info(Default::default()))` to check WebAuthn
availability and select by link. Explicit NFC uses the standard FIDO AID.
USB and unspecified links try the USB management AID first, with one legacy
fallback on SELECT `6A82`. No CTAP command is replayed.

The default `clientpin` feature adds ClientPIN protocols 1/2, credential
management, authenticatorConfig and fragmented largeBlobs. WebAuthn ceremonies
(clientDataJSON, attestation trust, rpId policy) remain host-side.

The crate builds and parses messages only; your application owns the transport and
drives every exchange. Most applications should depend on the
[`canokey`](https://docs.rs/canokey) facade instead — it re-exports this crate as
`canokey::ctap` (where `clientpin` is opt-in). Depend on `canokey-ctap` directly
for standalone FIDO2 access.

- Documentation: <https://docs.rs/canokey-ctap>
- Repository and examples: <https://github.com/canokeys/libcanokey>

License: Apache-2.0
