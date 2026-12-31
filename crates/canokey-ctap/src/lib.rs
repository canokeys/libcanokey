//! CTAP/FIDO2 client for CanoKey: the ISO 7816 transport envelope plus CTAP2 foundations.
//!
//! Most applications should depend on the `canokey` facade, which re-exports this
//! crate as `canokey::ctap` (the `clientpin` feature is opt-in there, default here).
//!
//! This crate implements the ISO 7816 envelope of the CTAP transport:
//! SELECT of the FIDO2 application by DF name, CTAP command wrapping with
//! `CLA 80 / INS 10`, 61xx response continuation via GET RESPONSE with class
//! byte 80, and status-word classification. The caller supplies the complete
//! CTAP message (first byte the CTAP command, for example 0x01 for
//! authenticatorMakeCredential) and interprets the returned payload.
//!
//! # CTAP2 layer
//!
//! On top of the envelope, this crate provides the dependency-free building
//! blocks of a CTAP2 client: [`status`] types the CTAP status byte and
//! classifies failures, [`cbor`] implements the strict canonical CBOR
//! authenticators speak, [`cose`] parses and encodes COSE public keys, and
//! [`authdata`] parses `authenticatorData`. Note the convention used
//! throughout: for CTAP-level failures
//! [`Error::application_status`](canokey_protocol::Error::application_status)
//! carries the raw CTAP status byte, while
//! [`Error::status_word`](canokey_protocol::Error::status_word) is reserved
//! for ISO 7816 status words.
//!
//! # ClientPIN
//!
//! With the default `clientpin` feature, `pin` implements the host side of
//! authenticatorClientPIN (0x06) for pin/UV auth protocols 1 and 2: key
//! agreement, PIN set/change, and pinUvAuthToken retrieval. All randomness
//! (ephemeral scalars, V2 IVs) is caller-supplied.
//!
//! # Credential management
//!
//! Also behind `clientpin`, the `credmgmt` module implements
//! authenticatorCredentialManagement (0x0A): storage counters, RP and
//! credential enumeration with in-operation GetNext loops, credential
//! deletion and user-information updates, all authenticated with a
//! pinUvAuthToken from the `pin` module.
//!
//! # Large blobs
//!
//! Also behind `clientpin`, the `largeblob` module implements
//! authenticatorLargeBlobs (0x0C): reading and replacing the authenticator's
//! serialized large-blob array. The library owns the fragmentation; writes
//! are authenticated with a pinUvAuthToken carrying the largeBlobWrite
//! permission when the device has a PIN set.
//!
//! # Authenticator configuration
//!
//! Also behind `clientpin`, the `config` module implements
//! authenticatorConfig (0x0D): toggleAlwaysUv, setMinPINLength and
//! enableLongTouchForReset, authenticated with a pinUvAuthToken carrying the
//! authenticatorConfig permission. These are persistent device configuration
//! changes.
//!
//! # U2F / CTAP1
//!
//! [`u2f`] implements the legacy CTAP1 raw commands (REGISTER, AUTHENTICATE
//! with its check-only variant, and VERSION) as plain CLA-00 APDUs on the
//! selected FIDO2 applet, without a `clientpin` gate: no resident keys and
//! no PIN. Firmware 4.0.x supports CTAP2 and returns `6D00` for U2F commands.
//!
//! # hmac-secret extension
//!
//! [`hmacsecret`] implements the platform side of the CTAP 2.x hmac-secret
//! extension and the CanoKey-specific hmac-secret-mc makeCredential variant:
//! the declaration flag on [`MakeCredentialParams`], and (with `clientpin`)
//! the encrypted salt exchange through `HmacSecretInput`, built from a
//! `pin` key-agreement session. The exchange needs key agreement only; it
//! does not require a PIN to be set on the device.
//!
//! # Cargo features
//!
//! - `clientpin` (default): the `pin` module and its RustCrypto
//!   dependencies (`p256`, `sha2`, `hmac`, `hkdf`, `aes`, `cbc`), all pure
//!   Rust. With the feature disabled the envelope and the dependency-free
//!   CTAP2 foundations remain available.
//!
//! # CTAP2 commands
//!
//! [`ctap2`] provides the typed command-level operations:
//! [`ctap2::get_info`] (authenticatorGetInfo), [`ctap2::make_credential`],
//! [`ctap2::get_assertion`] and [`ctap2::get_next_assertion`],
//! [`ctap2::reset`] and [`ctap2::selection`]. Each operation sends the
//! explicit SELECT followed by one wrapped CTAP message, classifies a
//! non-success CTAP status byte into a typed error in the Command phase, and
//! parses the response CBOR strictly. Use [`for_profile`] for connection-aware
//! selection and WebAuthn availability checks.
//!
//! # Wire format
//!
//! Standalone operations send `00 A4 04 00 08 <FIDO2 AID>`. USB and unknown
//! links start with [`FIDO2_USB_AID`] and fall back once to [`FIDO2_AID`] only
//! on SELECT `6A82`. Use [`Operation::with_medium`] with [`ConnectionMedium::Nfc`]
//! to select [`FIDO2_AID`] directly. No CTAP command is replayed. Messages use
//! `80 10 00 00 <Lc> <message>` with no Le byte. Messages up to 255 bytes use
//! short Lc; longer messages use the extended three-byte Lc (`00 hi lo`) when
//! the caller's exchange options permit extended encoding, otherwise command
//! chaining with CLA bit 0x10. Responses arriving with a 61xx status are
//! followed by `80 C0 00 00 <SW2>` until a terminal status word.
//!
//! The response data of a successful exchange is one CTAP status byte (0x00
//! for CTAP1_ERR_SUCCESS) followed by the payload, concatenated across any
//! continuation fragments. See [`CtapResponse`].
//!
//! # Lifecycle
//!
//! Factories copy their inputs and own no connection or card state. Cancel or
//! drop never sends APDUs, rolls back card state, or reconnects; hold one
//! exclusive application connection from `start` until completion or failure.
//! Nothing is retried automatically.
//!
//! # Example: offline authenticatorGetInfo transcript
//!
//! ```
//! use canokey_ctap::transceive;
//! use canokey_protocol::{OperationOptions, Step};
//! let mut op = transceive(&[0x04], OperationOptions::default())?;
//! assert_eq!(op.start()?, Step::Exchange);
//! assert_eq!(op.command()?.as_bytes(),
//!     &[0x00, 0xa4, 0x04, 0x00, 0x08, 0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44]);
//! assert_eq!(op.advance(&[0x90, 0x00])?, Step::Exchange);
//! assert_eq!(op.command()?.as_bytes(), &[0x80, 0x10, 0x00, 0x00, 0x01, 0x04]);
//! assert_eq!(op.advance(&[0x00, 0x61, 0x02])?, Step::Exchange);
//! assert_eq!(op.command()?.as_bytes(), &[0x80, 0xc0, 0x00, 0x00, 0x02]);
//! assert_eq!(op.advance(&[0xa1, 0x01, 0x90, 0x00])?, Step::Done);
//! let response = op.take_result()?;
//! assert!(response.status().is_success());
//! assert_eq!(response.payload(), &[0xa1, 0x01]);
//! # Ok::<(), canokey_protocol::Error>(())
//! ```
//!
//! # Errors
//!
//! Invalid arguments (including empty messages), option budgets and input
//! limits fail before any I/O. A final SELECT status 6A82 maps to
//! [`ErrorKind::UnsupportedDevice`],
//! 6985 to ConditionsNotSatisfied, and 6D00 to UnsupportedFeature; other
//! status words are retained raw as UnexpectedStatusWord. Malformed responses
//! fail as InvalidResponse in the Parsing phase.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use canokey_protocol::operation::engine::{Action, Machine};
use canokey_protocol::operation::{Continuation, LogicalCommand, ResponseData};
pub use canokey_protocol::ConnectionMedium;
use canokey_protocol::{
    ApduHeader, Error, ErrorKind, ExpectedLength, Operation, OperationOptions, Phase, SecretBytes,
};

use std::fmt;

pub mod authdata;
pub mod cbor;
#[cfg(feature = "clientpin")]
pub mod config;
pub mod cose;
#[cfg(feature = "clientpin")]
pub mod credmgmt;
pub mod ctap2;
pub mod hmacsecret;
#[cfg(feature = "clientpin")]
pub mod largeblob;
#[cfg(feature = "clientpin")]
pub mod pin;
pub mod status;
pub mod u2f;

pub use ctap2::{
    get_assertion, get_info, get_next_assertion, make_credential, reset, selection,
    AuthenticatorInfo, GetAssertionParams, GetAssertionResponse, MakeCredentialParams,
    MakeCredentialResponse, PinUvAuth, PinUvAuthProtocol, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, RelyingParty, UserEntity, MAX_RP_ID_LEN, MAX_USER_ID_LEN,
};
#[cfg(feature = "clientpin")]
pub use hmacsecret::HmacSecretInput;
pub use hmacsecret::HmacSecretSalts;
#[cfg(feature = "clientpin")]
pub use pin::{
    change_pin, get_key_agreement, get_pin_retries, get_pin_token, get_pin_token_with_permissions,
    set_pin, Permissions, PinRetries, PinSession, PinToken,
};
pub use status::{CtapErrorCode, CtapStatus};

/// The standard NFC and legacy FIDO2 application identifier (DF name): `A0 00 00 06 47 2F 00 01`.
pub const FIDO2_AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];

/// CanoKey USB management AID (firmware 3.1.2 and later): `F0 43 41 4E 4F 46 49 44`.
///
/// USB and unspecified links try this first, falling back to [`FIDO2_AID`]
/// only on SELECT status `6A82`. Explicit NFC uses [`FIDO2_AID`] directly.
pub const FIDO2_USB_AID: [u8; 8] = [0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44];

/// Owned CTAP response: the status byte and the payload that follows it.
///
/// The payload is retained in a protected, zeroizing buffer because it can
/// carry credential material. Debug is redacted; only [`Self::payload`]
/// exposes the bytes.
pub struct CtapResponse {
    status: CtapStatus,
    payload: SecretBytes,
}
impl CtapResponse {
    /// Return the CTAP status byte; a raw non-success code is not an error here.
    pub fn status(&self) -> CtapStatus {
        self.status
    }
    /// Borrow the payload after the status byte (CBOR for CTAP2 responses).
    /// Interpreting these bytes remains the caller's responsibility.
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }
}
impl fmt::Debug for CtapResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtapResponse")
            .field("status", &self.status)
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

/// Raw CTAP logical-command builders.
///
/// Except for the SELECT builders, these require the FIDO2 applet to
/// be selected already. They perform no status mapping or CBOR handling.
/// Prefer the crate-level factories for complete standalone operations.
pub mod command {
    use super::*;
    /// Build SELECT for CanoKey USB management by DF name, without Le.
    ///
    /// This raw builder uses [`FIDO2_USB_AID`] and performs no fallback.
    /// On `6A82`, composition callers may issue [`select_standard`].
    pub fn select() -> LogicalCommand {
        select_aid(&FIDO2_USB_AID)
    }

    /// Build standard FIDO2 SELECT for NFC or legacy firmware, without Le.
    ///
    /// This raw builder uses [`FIDO2_AID`] and performs no status handling.
    pub fn select_standard() -> LogicalCommand {
        select_aid(&FIDO2_AID)
    }

    fn select_aid(aid: &[u8]) -> LogicalCommand {
        LogicalCommand::new(
            ApduHeader::new(0x00, 0xa4, 0x04, 0x00),
            aid.to_vec(),
            ExpectedLength::Absent,
        )
    }
    /// Wrap a complete CTAP message as CTAP_INS_MSG: `80 10 00 00 <Lc> <msg>`.
    ///
    /// The first message byte is the CTAP command. Chaining and extended Lc
    /// are permitted, continuation uses GET RESPONSE with class byte 80, and
    /// no Le is sent; the firmware has no wrong-Le (6Cxx) correction path.
    pub fn msg(message: &[u8]) -> LogicalCommand {
        let mut command = LogicalCommand::new(
            ApduHeader::new(0x80, 0x10, 0x00, 0x00),
            message.to_vec(),
            ExpectedLength::Absent,
        );
        command.allow_chaining = true;
        command.allow_extended = true;
        command.continuation = Continuation::Iso7816 { cla: 0x80 };
        command
    }
}

/// Build a standalone CTAP or U2F operation after checking WebAuthn access.
/// The new operation uses the profile's link and retains no profile reference.
/// The factory must return a fresh unstarted operation with its own SELECT.
///
/// ```
/// # use canokey_compat::{DeviceObservations, DeviceProfile};
/// # use canokey_ctap::{ConnectionMedium, for_profile, get_info};
/// let profile = DeviceProfile::from_observations(DeviceObservations::new(b"4.0.0".to_vec()))?
///     .with_medium(ConnectionMedium::Nfc)?;
/// let mut op = for_profile(&profile, || get_info(Default::default()))?;
/// op.start()?;
/// assert_eq!(&op.command()?.as_bytes()[5..], &canokey_ctap::FIDO2_AID);
/// # Ok::<(), canokey_protocol::Error>(())
/// ```
///
/// # Errors
/// Returns a capability error before calling the factory when WebAuthn is
/// unavailable. Reset transport and physical touch requirements are checked before
/// start. Use the profile-aware long-touch factory to check before token
/// processing as well. Propagates factory and [`Operation::with_medium`] errors.
pub fn for_profile<T>(
    profile: &canokey_compat::DeviceProfile,
    build: impl FnOnce() -> Result<Operation<T>, Error>,
) -> Result<Operation<T>, Error> {
    profile
        .capability(canokey_compat::Capability::WebAuthn)
        .require()?;
    let operation = build()?;
    if operation.requires_reset_transport() {
        profile.check_ctap_reset_transport()?;
    }
    if operation.requires_physical_touch() {
        profile
            .capability(canokey_compat::Capability::TouchPolicy)
            .require()?;
    }
    operation.with_medium(profile.medium())
}

// Only this wrapper selects. Inner machines start exactly once after success.
enum SelectionStage {
    Start(ConnectionMedium),
    Usb,
    Standard,
    Selected,
}
struct Selection<M> {
    stage: SelectionStage,
    inner: M,
}
impl<T, M: Machine<T>> Machine<T> for Selection<M> {
    fn set_medium(&mut self, medium: ConnectionMedium) -> Result<(), Error> {
        self.stage = SelectionStage::Start(medium);
        Ok(())
    }
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<T>, Error> {
        use SelectionStage::*;
        match self.stage {
            Start(ConnectionMedium::Nfc) => {
                self.stage = Standard;
                Ok(Action::Command(command::select_standard()))
            }
            Start(_) => {
                self.stage = Usb;
                Ok(Action::Command(command::select()))
            }
            Usb if response.as_ref().is_some_and(|r| r.status.raw() == 0x6a82) => {
                self.stage = Standard;
                Ok(Action::Command(command::select_standard()))
            }
            Usb | Standard => {
                response
                    .ok_or_else(|| Error::new(ErrorKind::ProtocolViolation))?
                    .ensure_success(Phase::Select)?;
                self.stage = Selected;
                self.inner.next(None)
            }
            Selected => self.inner.next(response),
        }
    }
    fn progress(&self) -> Option<&T> {
        self.inner.progress()
    }
    fn take_progress(&mut self) -> Option<T> {
        self.inner.take_progress()
    }
}

fn selected_operation<T>(
    machine: impl Machine<T> + 'static,
    options: OperationOptions,
) -> Result<Operation<T>, Error> {
    // Both AIDs have the same length and framing.
    canokey_protocol::operation::validate_command(&command::select(), options)?;
    Operation::from_machine(
        Selection {
            stage: SelectionStage::Start(ConnectionMedium::Unknown),
            inner: machine,
        },
        options,
    )
}

struct Selected;
impl Machine<()> for Selected {
    fn next(&mut self, _: Option<ResponseData>) -> Result<Action<()>, Error> {
        Ok(Action::Done(()))
    }
}

type Parser<T> = Box<dyn FnOnce(ResponseData) -> Result<T, Error> + Send>;
struct Single<T> {
    command: Option<LogicalCommand>,
    parse: Option<Parser<T>>,
}
impl<T> Machine<T> for Single<T> {
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<T>, Error> {
        let invalid = || Error::new(ErrorKind::OperationStateError);
        match response {
            None => Ok(Action::Command(self.command.take().ok_or_else(invalid)?)),
            Some(response) => {
                let parse = self.parse.take().ok_or_else(invalid)?;
                Ok(Action::Done(parse(response)?))
            }
        }
    }
}

fn single<T: 'static>(
    command: LogicalCommand,
    options: OperationOptions,
    parse: impl FnOnce(ResponseData) -> Result<T, Error> + Send + 'static,
) -> Result<Operation<T>, Error> {
    canokey_protocol::operation::validate_command(&command, options)?;
    selected_operation(
        Single {
            command: Some(command),
            parse: Some(Box::new(parse)),
        },
        options,
    )
}

fn checked_message(message: &[u8], options: OperationOptions) -> Result<(), Error> {
    if message.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    if message.len() > options.limits.max_input_bytes {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    Ok(())
}

fn parse_response(response: ResponseData) -> Result<CtapResponse, Error> {
    response.ensure_success(Phase::Command)?;
    let (&status, payload) = response
        .data
        .as_bytes()
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing))?;
    Ok(CtapResponse {
        status: CtapStatus::from_raw(status),
        payload: SecretBytes::new(payload.to_vec()),
    })
}

/// InvalidResponse in the Parsing phase, for malformed card-controlled data.
pub(crate) fn invalid() -> Error {
    Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing)
}

/// Require a present CBOR value, mapping `None` to a parse failure.
pub(crate) fn required(value: Option<&cbor::Value>) -> Result<&cbor::Value, Error> {
    value.ok_or_else(invalid)
}

/// Classify the CTAP status byte, then parse the response payload.
pub(crate) fn typed<T>(
    response: CtapResponse,
    parse: impl FnOnce(&[u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    if let Some(error) = response.status().into_error(Phase::Command) {
        return Err(error);
    }
    parse(response.payload())
}

/// Require an empty response payload, as CTAP2 specifies for mutating
/// commands; a payload would be a protocol violation by the authenticator.
pub(crate) fn empty_payload(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Select the FIDO2 applet, returning no result beyond successful selection.
///
/// NFC selects [`FIDO2_AID`] directly. Other links try [`FIDO2_USB_AID`], then [`FIDO2_AID`] only
/// on `6A82`. Both SELECTs use `00 A4 04 00 08 <AID>` without Le; the caller
/// owns the selected context. Successful selection does not authenticate
/// anything and may invalidate other applet state on the card.
///
/// # Errors
/// Invalid options fail before I/O. A final SELECT status 6A82 maps to
/// [`ErrorKind::UnsupportedDevice`]; other status, transport and budget
/// failures are terminal and retained in the operation.
pub fn select_application(options: OperationOptions) -> Result<Operation<()>, Error> {
    selected_operation(Selected, options)
}

/// Send one CTAP message to an already selected FIDO2 applet.
///
/// This profile-free form emits a single `80 10 00 00` command without any
/// SELECT; the caller owns the selected context, as with PIV `*_selected`
/// factories. The message is the complete raw CTAP message whose first byte
/// is the CTAP command. Large responses are reassembled through 61xx/GET
/// RESPONSE with class byte 80. Cancel/drop sends nothing further.
///
/// # Errors
/// An empty message fails as [`ErrorKind::InvalidArgument`] before any I/O,
/// and a message longer than `options.limits.max_input_bytes` fails as
/// [`ErrorKind::LimitExceeded`]. During execution, 6985 maps to
/// ConditionsNotSatisfied, 6D00 to UnsupportedFeature, and other non-success
/// status words to their classified errors. A successful status word with an
/// empty response (no CTAP status byte) is InvalidResponse in the Parsing
/// phase. CBOR interpretation and non-success CTAP codes remain the caller's.
pub fn transceive_selected(
    message: &[u8],
    options: OperationOptions,
) -> Result<Operation<CtapResponse>, Error> {
    checked_message(message, options)?;
    let command = command::msg(message);
    canokey_protocol::operation::validate_command(&command, options)?;
    Operation::from_machine(
        Single {
            command: Some(command),
            parse: Some(Box::new(parse_response)),
        },
        options,
    )
}

/// Select the FIDO2 applet, send one CTAP message, and feed the response to
/// a typed parser. Used by the command-level operations in [`ctap2`].
pub(crate) fn select_then<T: 'static>(
    message: &[u8],
    options: OperationOptions,
    parse: impl FnOnce(CtapResponse) -> Result<T, Error> + Send + 'static,
) -> Result<Operation<T>, Error> {
    let options = options.validate()?;
    checked_message(message, options)?;
    single(command::msg(message), options, move |response| {
        parse(parse_response(response)?)
    })
}

/// Select the FIDO2 applet and send one CTAP message within that selection.
///
/// The operation negotiates SELECT (Phase::Select, so a final 6A82 maps to
/// [`ErrorKind::UnsupportedDevice`]) followed by the wrapped CTAP command
/// (Phase::Command). Everything else matches [`transceive_selected`].
///
/// # Errors
/// See [`transceive_selected`] and [`select_application`].
pub fn transceive(
    message: &[u8],
    options: OperationOptions,
) -> Result<Operation<CtapResponse>, Error> {
    select_then(message, options, Ok)
}
