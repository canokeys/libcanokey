//! Explicit randomized Ed25519 signing of an empty message using an offline card.
mod support;
use canokey::{piv::*, SecretBytes};
use support::{execute, AppResult};
fn main() -> AppResult<()> {
    let profile = support::probe()?;
    let operation = sign_streaming(
        &profile,
        Slot::Signature,
        StreamingSignInput::Ed25519Randomized(SecretBytes::default()),
        Access::Pin(Pin::from_bytes(b"123456")?),
        Default::default(),
    )?;
    drop(profile);
    let mut reply = vec![0x7c, 66, 0x82, 64];
    reply.extend([0x42; 64]);
    reply.extend([0x90, 0]);
    let signature = execute(
        operation,
        &[
            (&[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], &[0x90, 0]),
            (b"\x00\x20\x00\x80\x08123456\xff\xff", &[0x90, 0]),
            (&[0, 0x87, 0xff, 0x9c, 6, 0x7c, 4, 0x82, 0, 0x81, 0], &reply),
        ],
    )?;
    println!(
        "signature: {:?}, {:?}, {} bytes",
        signature.algorithm(),
        signature.encoding(),
        signature.as_bytes().len()
    );
    Ok(())
}
