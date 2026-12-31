//! PIV commands used by the device probe even when key operations are disabled.
use crate::protocol::{operation::LogicalCommand, ApduHeader, ExpectedLength};
pub(crate) fn cmd(ins: u8, p1: u8, p2: u8, data: Vec<u8>, le: ExpectedLength) -> LogicalCommand {
    LogicalCommand::new(ApduHeader::new(0, ins, p1, p2), data, le)
}
/// Build SELECT PIV. This can invalidate card authentication state.
pub fn select() -> LogicalCommand {
    cmd(0xa4, 4, 0, vec![0xa0, 0, 0, 3, 8], ExpectedLength::Absent)
}
pub(crate) fn read(ins: u8, p1: u8, p2: u8, data: Vec<u8>) -> LogicalCommand {
    let mut c = cmd(ins, p1, p2, data, ExpectedLength::Exact(256));
    c.correct_le = true;
    c
}
/// Build GET VERSION for the PIV application, not actual CanoKey firmware.
pub fn version() -> LogicalCommand {
    read(0xfd, 0, 0, vec![])
}
/// Build algorithm-configuration discovery; the caller must establish probe safety.
pub fn algorithm_config() -> LogicalCommand {
    read(0xee, 1, 0, vec![])
}
