//! Offline transport shared by the examples.
use canokey::{probe_device, DeviceProfile, Operation, Step};

pub type AppResult<T> = Result<T, Box<dyn std::error::Error>>;
type Exchange<'a> = (&'a [u8], &'a [u8]);

pub fn probe() -> AppResult<DeviceProfile> {
    execute(
        probe_device(Default::default())?,
        &[
            (&[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0, 0], &[0x90, 0]),
            (&[0, 0x31, 0, 0, 0], b"4.0.0\x90\x00"),
            (&[0, 0x31, 1, 0, 0], b"CanoKey Canary\x90\x00"),
            (&[0, 0x32, 0, 0, 0], &[1, 2, 3, 4, 0x90, 0]),
            (&[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8, 0], &[0x90, 0]),
            (&[0, 0xfd, 0, 0, 0], &[6, 1, 0, 0x90, 0]),
            (
                &[0, 0xee, 1, 0, 0],
                &[
                    1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x15, 0x54, 0xe3, 0xe6, 0xe2, 0xe5, 0xe8, 0xe9,
                    0xe4, 0xe7, 0x90, 0,
                ],
            ),
        ],
    )
}

pub fn execute<T>(mut op: Operation<T>, transcript: &[Exchange<'_>]) -> AppResult<T> {
    drive(&mut op, transcript)?;
    Ok(op.take_result()?)
}

pub fn drive<T>(op: &mut Operation<T>, transcript: &[Exchange<'_>]) -> AppResult<()> {
    // Hold an exclusive connection for the entire operation.
    let mut rows = transcript.iter();
    let mut step = op.start()?;
    while step == Step::Exchange {
        let command = op.command()?.as_bytes();
        // Replace the lookup with one raw exchange. Preserve SW1/SW2 and
        // let the operation handle continuation and retries.
        let &(expected, response) = rows.next().ok_or("unexpected exchange")?;
        if command != expected {
            return Err("command differs from transcript".into());
        }
        step = op.advance(response)?;
    }
    if rows.next().is_some() {
        return Err("unused transcript entries".into());
    }
    Ok(())
}
