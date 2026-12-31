//! Read and replace the NDEF message stored on a CanoKey.
//!
//! With a probed device, use [`read_message_with_profile`] and
//! [`write_message_with_profile`] to check NDEF availability before SELECT.
//! Without a profile, use [`read_message`] and [`write_message`].
//! Both paths select the file advertised by the capability container and
//! transfer up to 240 bytes per command using short APDUs.
//!
//! # Read an NDEF message
//!
//! The example below drives a read against an offline transcript; on real
//! hardware, send each command APDU over your own transport and advance with
//! the complete response including the status word.
//!
//! ```
//! use canokey_ndef::read_message;
//! use canokey_protocol::Step;
//! let mut op = read_message(Default::default())?;
//! assert_eq!(op.start()?, Step::Exchange);
//! assert_eq!(
//!     op.command()?.as_bytes(),
//!     &[0x00, 0xa4, 0x04, 0x00, 0x07, 0xd2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01]
//! );
//! // SELECT applet and SELECT CC succeed; the CC advertises NDEF file 0x0001
//! // with a writable 1024-byte file.
//! op.advance(&[0x90, 0x00])?;
//! op.advance(&[0x90, 0x00])?;
//! op.advance(&[
//!     0x00, 0x0f, 0x20, 0x00, 0xff, 0x00, 0xff, 0x04, 0x06, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00,
//!     0x90, 0x00,
//! ])?;
//! // SELECT NDEF data file succeeds; NLEN is zero, so no message bytes follow.
//! op.advance(&[0x90, 0x00])?;
//! assert_eq!(op.advance(&[0x00, 0x00, 0x90, 0x00])?, Step::Done);
//! assert!(op.take_result()?.is_empty());
//! # Ok::<(), canokey_protocol::Error>(())
//! ```
//!
//! # Status word mapping
//!
//! 0x6A82 maps to [`ErrorKind::UnsupportedDevice`] only for the initial applet
//! SELECT ([`Phase::Select`]) and to [`ErrorKind::NotFound`] for the CC/NDEF
//! file selects; 0x6982 maps to [`ErrorKind::SecurityStatusNotSatisfied`]
//! (the read-only write check, also applied client-side from the CC) and
//! 0x6985 to [`ErrorKind::ConditionsNotSatisfied`]
//! (for example UPDATE BINARY without a selected data file). Unmapped status
//! words remain [`ErrorKind::UnexpectedStatusWord`] with the raw status.
//!
//! # Replacing a message
//!
//! [`write_message`] checks write access and capacity before clearing the
//! length. An empty message needs only this update. For a nonempty message,
//! the last update commits the new length. If a response is lost, read the
//! message again before deciding whether to retry.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use canokey_protocol::operation::engine::{Action, Machine};
use canokey_protocol::operation::{validate_command, LogicalCommand, ResponseData};
use canokey_protocol::{
    ApduHeader, Error, ErrorKind, ExpectedLength, Operation, OperationOptions, Phase, SecretBytes,
};
use std::fmt;

/// NDEF applet application identifier, selected by DF name.
const NDEF_AID: [u8; 7] = [0xd2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01];
/// Capability container file identifier inside the NDEF applet.
const CC_FILE_ID: u16 = 0xe103;
/// Capability container length in bytes; firmware bounds CC reads to this.
const CC_LEN: usize = 15;
/// Largest READ/UPDATE BINARY chunk, keeping every APDU within short encoding.
const CHUNK: usize = 240;
/// Hard firmware maximum for one NDEF message, excluding the two NLEN bytes.
pub const MAX_MESSAGE_LENGTH: usize = 1022;

/// Parsed NDEF capability container (CC) limits.
///
/// The CC is 15 bytes: CCLEN, mapping version, MLe/MLc, then the NDEF file
/// control TLV whose value carries the NDEF file ID, the maximum file size
/// and the read/write access bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdefCapability {
    /// NDEF data file identifier advertised by the CC file control TLV, used
    /// for the NDEF file SELECT (Type 4 Tag: the CC declares the file).
    pub file_id: u16,
    /// Largest storable message in bytes, excluding the two NLEN bytes: the
    /// CC maximum file size minus two, clamped to [`MAX_MESSAGE_LENGTH`].
    pub max_message_length: usize,
    /// Whether the CC write-access byte is nonzero, meaning the device
    /// rejects UPDATE BINARY on the NDEF data file with 0x6982.
    pub read_only: bool,
}

/// An owned NDEF message read from the device.
///
/// The bytes are the raw message without the two NLEN length bytes. They are
/// held in a zeroizing buffer and redacted from `Debug` output.
#[derive(Clone)]
pub struct NdefMessage(SecretBytes);
impl NdefMessage {
    /// Borrow the raw NDEF message bytes, excluding the two NLEN bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
    /// Return the message length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Return whether the message is empty (the device reported NLEN zero).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl fmt::Debug for NdefMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NdefMessage([REDACTED])")
    }
}

/// Build SELECT by DF name for the NDEF applet.
fn select_applet() -> LogicalCommand {
    LogicalCommand::new(
        ApduHeader::new(0x00, 0xa4, 0x04, 0x00),
        NDEF_AID.to_vec(),
        ExpectedLength::Absent,
    )
}
/// Build SELECT by two-byte big-endian file ID inside the NDEF applet.
fn select_file(file_id: u16) -> LogicalCommand {
    LogicalCommand::new(
        ApduHeader::new(0x00, 0xa4, 0x00, 0x0c),
        file_id.to_be_bytes().to_vec(),
        ExpectedLength::Absent,
    )
}
/// Build READ BINARY at a big-endian P1/P2 offset with a short Le.
fn read_binary(offset: u16, length: usize) -> LogicalCommand {
    LogicalCommand::new(
        ApduHeader::new(0x00, 0xb0, (offset >> 8) as u8, offset as u8),
        vec![],
        ExpectedLength::Exact(length as u32),
    )
}
/// Build UPDATE BINARY at a big-endian P1/P2 offset with owned chunk data.
fn update_binary(offset: u16, data: &[u8]) -> LogicalCommand {
    LogicalCommand::new(
        ApduHeader::new(0x00, 0xd6, (offset >> 8) as u8, offset as u8),
        data.to_vec(),
        ExpectedLength::Absent,
    )
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing)
}

/// Parse the 15-byte capability container into validated limits.
///
/// # Errors
/// Returns [`ErrorKind::InvalidResponse`] at [`Phase::Parsing`] unless the
/// data is exactly 15 bytes, contains the 04/06 NDEF file control TLV
/// marker at bytes 7..9, and declares a maximum file size of at least two.
fn parse_cc(data: &[u8]) -> Result<NdefCapability, Error> {
    if data.len() != CC_LEN || data[7] != 0x04 || data[8] != 0x06 {
        return Err(invalid());
    }
    let max_file_size = u16::from_be_bytes([data[11], data[12]]) as usize;
    if max_file_size < 2 {
        return Err(invalid());
    }
    Ok(NdefCapability {
        file_id: u16::from_be_bytes([data[9], data[10]]),
        max_message_length: (max_file_size - 2).min(MAX_MESSAGE_LENGTH),
        read_only: data[14] != 0,
    })
}

/// Largest read chunk fitting the exchange response budget (at least one).
fn read_chunk(options: &OperationOptions) -> usize {
    CHUNK.min(options.exchange.max_response_bytes - 2)
}
/// Largest write chunk fitting the exchange command budget.
fn write_chunk(options: &OperationOptions) -> Result<usize, Error> {
    let chunk = CHUNK.min(options.exchange.max_command_bytes.saturating_sub(6));
    if chunk == 0 {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    Ok(chunk)
}

enum CapabilityMachine {
    SelectApplet,
    SelectCc,
    ReadCc,
}

impl Machine<NdefCapability> for CapabilityMachine {
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<NdefCapability>, Error> {
        let Some(response) = response else {
            return Ok(Action::Command(select_applet()));
        };
        match self {
            Self::SelectApplet => {
                response.ensure_success(Phase::Select)?;
                *self = Self::SelectCc;
                Ok(Action::Command(select_file(CC_FILE_ID)))
            }
            Self::SelectCc => {
                response.ensure_success(Phase::Command)?;
                *self = Self::ReadCc;
                Ok(Action::Command(read_binary(0, CC_LEN)))
            }
            Self::ReadCc => {
                response.ensure_success(Phase::Command)?;
                Ok(Action::Done(parse_cc(response.data.as_bytes())?))
            }
        }
    }
}

fn command_response(response: Option<ResponseData>) -> Result<ResponseData, Error> {
    let response = response.ok_or_else(|| Error::new(ErrorKind::ProtocolViolation))?;
    response.ensure_success(Phase::Command)?;
    Ok(response)
}

enum ReadStep {
    Discover(CapabilityMachine),
    SelectNdef { capacity: usize },
    ReadNlen { capacity: usize },
    Message { remaining: usize },
}

struct ReadMachine {
    step: ReadStep,
    chunk: usize,
    bytes: SecretBytes,
}

impl Machine<NdefMessage> for ReadMachine {
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<NdefMessage>, Error> {
        let remaining = match &mut self.step {
            ReadStep::Discover(cc) => match cc.next(response)? {
                Action::Command(cmd) => return Ok(Action::Command(cmd)),
                Action::Done(capability) => {
                    self.step = ReadStep::SelectNdef {
                        capacity: capability.max_message_length,
                    };
                    return Ok(Action::Command(select_file(capability.file_id)));
                }
            },
            ReadStep::SelectNdef { capacity } => {
                command_response(response)?;
                self.step = ReadStep::ReadNlen {
                    capacity: *capacity,
                };
                return Ok(Action::Command(read_binary(0, 2)));
            }
            ReadStep::ReadNlen { capacity } => {
                let response = command_response(response)?;
                let nlen = response.data.as_bytes().try_into().map_err(|_| invalid())?;
                let length = u16::from_be_bytes(nlen) as usize;
                if length > *capacity {
                    return Err(invalid());
                }
                length
            }
            ReadStep::Message { remaining } => {
                let response = command_response(response)?;
                let want = (*remaining).min(self.chunk);
                if response.data.len() != want {
                    return Err(invalid());
                }
                self.bytes.extend(response.data.as_bytes());
                *remaining - want
            }
        };
        if remaining == 0 {
            return Ok(Action::Done(NdefMessage(std::mem::take(&mut self.bytes))));
        }
        self.step = ReadStep::Message { remaining };
        Ok(Action::Command(read_binary(
            2 + self.bytes.len() as u16,
            remaining.min(self.chunk),
        )))
    }
}

enum WriteStep {
    Discover(CapabilityMachine),
    SelectNdef,
    WriteChunks,
    FinalLength,
}

struct WriteMachine {
    step: WriteStep,
    message: SecretBytes,
    chunk: usize,
    offset: usize,
}

impl Machine<()> for WriteMachine {
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<()>, Error> {
        let command = match &mut self.step {
            WriteStep::Discover(cc) => match cc.next(response)? {
                Action::Command(cmd) => cmd,
                Action::Done(capability) => {
                    if capability.read_only {
                        return Err(
                            Error::new(ErrorKind::SecurityStatusNotSatisfied).at(Phase::Command)
                        );
                    }
                    if self.message.len() > capability.max_message_length {
                        return Err(Error::new(ErrorKind::LimitExceeded).at(Phase::Command));
                    }
                    self.step = WriteStep::SelectNdef;
                    select_file(capability.file_id)
                }
            },
            WriteStep::SelectNdef => {
                command_response(response)?;
                self.step = if self.message.is_empty() {
                    WriteStep::FinalLength
                } else {
                    WriteStep::WriteChunks
                };
                update_binary(0, &[0, 0])
            }
            WriteStep::WriteChunks if self.offset < self.message.len() => {
                command_response(response)?;
                let start = self.offset;
                self.offset = (start + self.chunk).min(self.message.len());
                update_binary(
                    2 + start as u16,
                    &self.message.as_bytes()[start..self.offset],
                )
            }
            WriteStep::WriteChunks => {
                command_response(response)?;
                self.step = WriteStep::FinalLength;
                update_binary(0, &(self.message.len() as u16).to_be_bytes())
            }
            WriteStep::FinalLength => {
                command_response(response)?;
                return Ok(Action::Done(()));
            }
        };
        Ok(Action::Command(command))
    }
}

/// Read the NDEF capability container: maximum message length and write access.
///
/// The operation selects the NDEF applet, selects the CC file and reads its
/// 15 bytes; no NDEF data file is touched. No device profile is required: no
/// NDEF variance is known across firmware versions, and a 0x6A82 applet
/// SELECT failure maps to [`ErrorKind::UnsupportedDevice`].
///
/// # Errors
/// Invalid options fail at construction; a CC read must fit the response and
/// exchange budgets before any I/O, otherwise [`ErrorKind::LimitExceeded`].
/// During execution, card status failures retain their phase and a malformed
/// CC returns [`ErrorKind::InvalidResponse`] at [`Phase::Parsing`].
pub fn read_capability(options: OperationOptions) -> Result<Operation<NdefCapability>, Error> {
    let options = options.validate()?;
    if options.limits.max_total_response_bytes < CC_LEN || options.limits.max_exchanges < 3 {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    validate_command(&read_binary(0, CC_LEN), options)?;
    Operation::from_machine(CapabilityMachine::SelectApplet, options)
}

/// Read the complete NDEF message, chunking READ BINARY at 240 bytes or less.
///
/// The operation selects the NDEF applet, reads and validates the CC, reads
/// the two-byte NLEN, then reads the message from offset two in explicit
/// offset chunks. An NLEN of zero completes without further reads; an NLEN
/// above the CC maximum message length fails before any allocation or
/// message read. The result owns its bytes and is redacted from `Debug`.
///
/// # Errors
/// Invalid options fail at construction. A worst-case read (CC + NLEN +
/// [`MAX_MESSAGE_LENGTH`] bytes, with its chunk exchanges) must fit the
/// operation budgets before any I/O, otherwise [`ErrorKind::LimitExceeded`].
/// During execution, card status failures retain their phase; a malformed
/// CC, short NLEN, oversized NLEN or short message chunk returns
/// [`ErrorKind::InvalidResponse`] at [`Phase::Parsing`].
pub fn read_message(options: OperationOptions) -> Result<Operation<NdefMessage>, Error> {
    let options = options.validate()?;
    if options.limits.max_total_response_bytes < CC_LEN + 2 + MAX_MESSAGE_LENGTH {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    let chunk = read_chunk(&options);
    let exchanges = 5 + MAX_MESSAGE_LENGTH.div_ceil(chunk);
    if options.limits.max_exchanges < exchanges {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    validate_command(&read_binary(0, CC_LEN), options)?;
    Operation::from_machine(
        ReadMachine {
            step: ReadStep::Discover(CapabilityMachine::SelectApplet),
            chunk,
            bytes: SecretBytes::default(),
        },
        options,
    )
}

/// Replace the complete NDEF message, chunking UPDATE BINARY at 240 bytes or less.
///
/// Copies the message into a zeroizing buffer. The operation checks the
/// capability container (CC) before any UPDATE. It clears NLEN, writes
/// the chunks from offset two and commits the new length. An empty
/// replacement completes after clearing NLEN. After a lost response, read
/// the message before retrying.
///
/// # Errors
/// Construction rejects messages over [`MAX_MESSAGE_LENGTH`] with
/// [`ErrorKind::InvalidArgument`] and insufficient exchange budgets with
/// [`ErrorKind::LimitExceeded`]. A read-only CC returns
/// [`ErrorKind::SecurityStatusNotSatisfied`]. A message exceeding the CC
/// capacity returns [`ErrorKind::LimitExceeded`]. Card errors retain their
/// status word and phase.
pub fn write_message(message: &[u8], options: OperationOptions) -> Result<Operation<()>, Error> {
    let options = options.validate()?;
    if message.len() > MAX_MESSAGE_LENGTH {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    let chunk = write_chunk(&options)?;
    // SELECT applet/CC/NDEF file, CC read, zero NLEN, message chunks, real NLEN.
    let exchanges = 5 + message.len().div_ceil(chunk) + usize::from(!message.is_empty());
    if options.limits.max_exchanges < exchanges || options.limits.max_total_response_bytes < CC_LEN
    {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    validate_command(&read_binary(0, CC_LEN), options)?;
    validate_command(&update_binary(0, &[0, 0]), options)?;
    if !message.is_empty() {
        validate_command(
            &update_binary(2, &message[..message.len().min(chunk)]),
            options,
        )?;
    }
    Operation::from_machine(
        WriteMachine {
            step: WriteStep::Discover(CapabilityMachine::SelectApplet),
            message: SecretBytes::new(message.to_vec()),
            chunk,
            offset: 0,
        },
        options,
    )
}

/// Read the capability container after checking NDEF availability.
/// The profile is borrowed only at construction. See [`read_capability`]
/// for framing, limits and errors. Unavailable NDEF fails before SELECT.
pub fn read_capability_with_profile(
    profile: &canokey_compat::DeviceProfile,
    options: OperationOptions,
) -> Result<Operation<NdefCapability>, Error> {
    profile
        .capability(canokey_compat::Capability::Ndef)
        .require()?;
    read_capability(options)
}

/// Read a message after checking NDEF availability. The profile is borrowed
/// only at construction. See [`read_message`] for framing, limits and errors.
/// Unavailable NDEF fails before SELECT.
pub fn read_message_with_profile(
    profile: &canokey_compat::DeviceProfile,
    options: OperationOptions,
) -> Result<Operation<NdefMessage>, Error> {
    profile
        .capability(canokey_compat::Capability::Ndef)
        .require()?;
    read_message(options)
}

/// Copy a replacement NDEF message after checking applet availability.
/// The profile is borrowed only at construction. See [`write_message`] for
/// limits, persistence and errors. Unavailable NDEF fails before SELECT.
pub fn write_message_with_profile(
    profile: &canokey_compat::DeviceProfile,
    message: &[u8],
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    profile
        .capability(canokey_compat::Capability::Ndef)
        .require()?;
    write_message(message, options)
}
