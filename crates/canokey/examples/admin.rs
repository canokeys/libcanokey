//! Offline Admin patch: the caller owns the profile, PIN, operation and I/O loop.
mod support;
use canokey::admin::{self, ConfigurationPatch, Pin, Request};
fn main() -> support::AppResult<()> {
    let profile = support::probe()?;
    let op = admin::operation(
        &profile,
        Request::Configure(ConfigurationPatch {
            led_on: Some(false),
            ..Default::default()
        }),
        Some(Pin::from_bytes(b"654321")?),
        Default::default(),
    )?;
    drop(profile);
    let transcript: &[(&[u8], &[u8])] = &[
        (&[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0], &[0x90, 0]),
        (b"\0\x20\0\0\x06654321", &[0x90, 0]),
        (&[0, 0x42, 0, 0, 0], &[1, 0, 0, 1, 1, 0x3f, 0x90, 0]),
        (&[0, 0x40, 1, 0], &[0x90, 0]),
    ];
    let result = support::execute(op, transcript)?;
    println!(
        "confirmed writes: {}; reprobe: {}",
        result.confirmed_writes, result.reprobe_required
    );
    Ok(())
}
