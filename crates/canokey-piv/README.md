# canokey-piv

PIV card operations for [CanoKey](https://canokeys.org) devices: selection,
PIN/PUK management, management-key authentication (3DES/AES), key generation and
import, signing, RSA decryption, key agreement, ML-KEM decapsulation, and
object/certificate I/O. Dedicated operations read and provision the F9
attestation signer with P-256 on 3.1.x and P-384 on 4.0.x.

The crate builds and parses APDUs only; your application owns the transport and
drives every exchange. Most applications should depend on the
[`canokey`](https://docs.rs/canokey) facade instead — it re-exports this crate as
`canokey::piv` and adds device probing. Depend on `canokey-piv` directly only when
you already hold a `DeviceProfile` and want PIV without the other applets.

Use the probed profile to select an enabled algorithm. ML-DSA-65 signing and
ML-KEM-768 decapsulation work on 3.1.x and 4.0.x. Firmware 4.0.x additionally
supports ML-DSA-44/87, ML-KEM-512/1024, Ed448 and X448.

- Documentation: <https://docs.rs/canokey-piv>
- Runnable examples: <https://github.com/canokeys/libcanokey/tree/main/crates/canokey/examples>
- API contracts: `docs/design/api-design.md` in the repository

License: Apache-2.0
