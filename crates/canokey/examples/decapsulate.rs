//! Offline ML-KEM-768 decapsulation: caller-owned profile, operation and transport.
mod support;
use canokey::{piv, SecretBytes};
use support::{execute, AppResult};

fn main() -> AppResult<()> {
    let profile = support::probe()?;
    // Fixture only: production ciphertext comes from the caller's encapsulation.
    let operation = piv::decapsulate(
        &profile,
        piv::Slot::KeyManagement,
        SecretBytes::new(vec![0x42; 1088]),
        piv::Access::Pin(piv::Pin::from_bytes(b"123456")?),
        Default::default(),
    )?;
    drop(profile);

    // Expected raw wire traffic belongs to the demo transport, never to callers
    // using real hardware: the operation produces SELECT, VERIFY and all chunks.
    let mut transcript = vec![
        (vec![0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], vec![0x90, 0]),
        (
            b"\x00\x20\x00\x80\x08123456\xff\xff".to_vec(),
            vec![0x90, 0],
        ),
    ];
    let mut template = vec![0x7c, 0x82, 4, 0x46, 0x82, 0, 0x86, 0x82, 4, 0x40];
    template.extend([0x42; 1088]);
    let mut response = vec![0x7c, 34, 0x82, 32];
    response.extend([0x73; 32]);
    response.extend([0x90, 0]);
    let chunks = template.chunks(255).collect::<Vec<_>>();
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        let mut command = vec![
            if last { 0 } else { 0x10 },
            0x87,
            0xe6,
            0x9d,
            chunk.len() as u8,
        ];
        command.extend_from_slice(chunk);
        transcript.push((
            command,
            if last {
                response.clone()
            } else {
                vec![0x90, 0]
            },
        ));
    }
    let slices = transcript
        .iter()
        .map(|(c, r)| (c.as_slice(), r.as_slice()))
        .collect::<Vec<_>>();
    let secret = execute(operation, &slices)?;
    // Apply the application's KDF/key confirmation here; never print secret bytes.
    println!("shared secret: {} bytes", secret.len());
    drop(secret);
    Ok(())
}
