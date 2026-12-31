//! Offline OpenPGP signing: attributes, PW1-sign, then a single target command.
mod support;
use canokey::{
    openpgp::{self, Access, Algorithm, Outcome, Password, PasswordReference, Request},
    SecretBytes,
};
fn main() -> support::AppResult<()> {
    let profile = support::probe()?;
    let op = openpgp::operation(
        &profile,
        Request::Sign(Algorithm::Ed25519, SecretBytes::new(b"hello".to_vec())),
        Some(Access {
            reference: PasswordReference::Pw1Sign,
            password: Password::from_bytes(b"654321")?,
        }),
        Default::default(),
    )?;
    drop(profile);
    let mut signature = vec![42; 64];
    signature.extend([0x90, 0]);
    let transcript: &[(&[u8], &[u8])] = &[
        (&[0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1], &[0x90, 0]),
        (
            &[0, 0xca, 0, 0x6e, 0],
            &[
                0x6e, 14, 0x73, 12, 0xc1, 10, 0x16, 0x2b, 6, 1, 4, 1, 0xda, 0x47, 15, 1, 0x90, 0,
            ],
        ),
        (b"\0\x20\0\x81\x06654321", &[0x90, 0]),
        (b"\0\x2a\x9e\x9a\x05hello", &signature),
    ];
    let Outcome::Signature { algorithm, bytes } = support::execute(op, transcript)? else {
        unreachable!()
    };
    println!("{algorithm:?} signature: {} bytes", bytes.len());
    Ok(())
}
