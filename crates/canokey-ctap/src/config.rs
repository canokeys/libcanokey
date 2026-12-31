//! authenticatorConfig (0x0D): persistent authenticator configuration,
//! authenticated by a pinUvAuthToken.
//!
//! Obtain a token with [`crate::pin::Permissions::AUTHENTICATOR_CONFIG`]
//! through [`crate::pin::get_pin_token_with_permissions`]. The returned
//! [`Operation`] selects FIDO2 and sends one authenticated command.
//! A successful response must have an empty payload. On failure,
//! `Error::application_status` retains the CTAP status byte if available.
//!
//! Configuration changes persist on the device. Firmware 2.0.x returns
//! CTAP2_ERR_UNHANDLED_REQUEST (0xF1) for authenticatorConfig.
//!
//! This module requires the `clientpin` feature.

use crate::cbor::{self, Value, Value::Unsigned};
use crate::pin::PinToken;
use crate::{empty_payload, invalid_argument, select_then, typed, PinUvAuthProtocol};
#[cfg(doc)]
use canokey_protocol::ErrorKind;
use canokey_protocol::{Error, Operation, OperationOptions};

const COMMAND_CONFIG: u8 = 0x0d;
const SUBCOMMAND_TOGGLE_ALWAYS_UV: u8 = 0x02;
const SUBCOMMAND_SET_MIN_PIN_LENGTH: u8 = 0x03;
const SUBCOMMAND_ENABLE_LONG_TOUCH_FOR_RESET: u8 = 0x04;

/// subCommandParams key: newMinPINLength (uint).
const PARAM_NEW_MIN_PIN_LENGTH: u64 = 0x01;
/// subCommandParams key: minPinLengthRPIDs (array of text). Note the CTAP
/// 2.1 numbering: RP IDs are key 2 and forcePinChange is key 3.
const PARAM_MIN_PIN_LENGTH_RP_IDS: u64 = 0x02;
/// subCommandParams key: forcePinChange (bool).
const PARAM_FORCE_PIN_CHANGE: u64 = 0x03;

/// Minimum value the firmware accepts for newMinPINLength
/// (`CTAP_DEFAULT_MIN_PIN_LENGTH`); the factory rejects smaller values.
pub const MIN_MIN_PIN_LENGTH: u8 = crate::pin::MIN_PIN_CODE_POINTS;
/// Maximum number of RP IDs the firmware stores for setMinPINLength
/// (`CTAP_MAX_RPIDS_FOR_SET_MIN_PIN_LENGTH`).
pub const MAX_MIN_PIN_LENGTH_RP_IDS: usize = 4;

// Config authenticates the 32-byte FF prefix, command, subcommand and
// exact encoded parameters. Omit the parameter bytes when absent.
fn message(
    subcommand: u8,
    params: Option<Value>,
    protocol: PinUvAuthProtocol,
    token: &PinToken,
) -> Result<Vec<u8>, Error> {
    let mut entries = vec![(Unsigned(1), Unsigned(u64::from(subcommand)))];
    let mut mac_input = vec![0xffu8; 32];
    mac_input.push(COMMAND_CONFIG);
    mac_input.push(subcommand);
    if let Some(params) = params {
        mac_input.extend_from_slice(&cbor::encode(&params)?);
        entries.push((Unsigned(2), params));
    }
    entries.push((Unsigned(3), Unsigned(u64::from(protocol.to_u8()))));
    let auth = token.authenticate(protocol, &mac_input);
    entries.push((Unsigned(4), Value::Bytes(auth.as_bytes().to_vec())));
    let mut message = vec![COMMAND_CONFIG];
    message.extend_from_slice(&cbor::encode(&Value::Map(entries))?);
    Ok(message)
}

/// Toggle the alwaysUv option: authenticatorConfig subcommand 0x02.
///
/// Wire format: `0x0D` followed by `{1: 0x02, 3: pinUvAuthProtocol,
/// 4: pinUvAuthParam}` (no subCommandParams; the MAC input is
/// `0xFF * 32 || 0x0D || 0x02`). The token must carry
/// [`crate::pin::Permissions::AUTHENTICATOR_CONFIG`].
///
/// Enabling alwaysUv requires user verification. On 3.1.x this disables
/// U2F registration and authentication. Firmware 4.0.x uses CTAP2 only.
/// The library always authenticates this persistent change.
///
/// # Errors
/// A non-success CTAP status byte is classified in the Command phase (0x33
/// PIN_AUTH_INVALID maps to [`ErrorKind::AuthenticationFailed`], 0x36
/// PUAT_REQUIRED to [`ErrorKind::SecurityStatusNotSatisfied`]). A non-empty
/// successful payload is [`ErrorKind::InvalidResponse`] in [`Phase::Parsing`](canokey_protocol::Phase::Parsing).
pub fn toggle_always_uv(
    token: &PinToken,
    protocol: PinUvAuthProtocol,
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    let message = message(SUBCOMMAND_TOGGLE_ALWAYS_UV, None, protocol, token)?;
    select_then(&message, options, |response| typed(response, empty_payload))
}

/// Set the minimum PIN length: authenticatorConfig subcommand 0x03.
///
/// Wire format: `0x0D` followed by `{1: 0x03, 2: {1: newMinPINLength,
/// 2?: minPinLengthRPIDs, 3?: forcePinChange}, 3: pinUvAuthProtocol,
/// 4: pinUvAuthParam}`; the MAC input is `0xFF * 32 || 0x0D || 0x03 ||
/// cbor(subCommandParams)`. `rp_ids` is omitted from the wire map when empty,
/// as is `force_pin_change` when `None`. The token must carry
/// [`crate::pin::Permissions::AUTHENTICATOR_CONFIG`].
///
/// **This is a persistent configuration change.** The firmware rejects a
/// `new_min_pin_length` below the currently stored minimum with 0x37
/// PIN_POLICY_VIOLATION ([`ErrorKind::InvalidPin`]), so the value can only
/// grow. Increasing it above the current PIN's length (or passing
/// `force_pin_change: Some(true)`) forces a PIN change and resets all
/// pinUvAuthTokens. The RP ID list bounds which relying parties may read the
/// minimum PIN length via the minPinLength extension.
///
/// # Errors
/// Construction fails before any I/O with [`ErrorKind::InvalidArgument`] when
/// `new_min_pin_length` is outside 4..=63, more than
/// [`MAX_MIN_PIN_LENGTH_RP_IDS`] RP IDs are given, or an RP ID is empty
/// or exceeds [`crate::MAX_RP_ID_LEN`] UTF-8 bytes.
/// Response failures follow [`toggle_always_uv`].
pub fn set_min_pin_length(
    token: &PinToken,
    protocol: PinUvAuthProtocol,
    new_min_pin_length: u8,
    force_pin_change: Option<bool>,
    rp_ids: Vec<String>,
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    if new_min_pin_length < MIN_MIN_PIN_LENGTH
        || usize::from(new_min_pin_length) > crate::pin::MAX_PIN_BYTES
        || rp_ids.len() > MAX_MIN_PIN_LENGTH_RP_IDS
        || rp_ids.iter().any(|id| !crate::ctap2::valid_rp_id(id))
    {
        return Err(invalid_argument());
    }
    let mut params = vec![(
        Unsigned(PARAM_NEW_MIN_PIN_LENGTH),
        Unsigned(u64::from(new_min_pin_length)),
    )];
    if !rp_ids.is_empty() {
        params.push((
            Unsigned(PARAM_MIN_PIN_LENGTH_RP_IDS),
            Value::Array(rp_ids.into_iter().map(Value::Text).collect()),
        ));
    }
    if let Some(force_pin_change) = force_pin_change {
        params.push((
            Unsigned(PARAM_FORCE_PIN_CHANGE),
            Value::Bool(force_pin_change),
        ));
    }
    let message = message(
        SUBCOMMAND_SET_MIN_PIN_LENGTH,
        Some(Value::Map(params)),
        protocol,
        token,
    )?;
    select_then(&message, options, |response| typed(response, empty_payload))
}

/// Enable the long-touch policy for authenticatorReset with
/// authenticatorConfig subcommand 0x04.
///
/// Wire format: `0x0D` followed by `{1: 0x04, 3: pinUvAuthProtocol,
/// 4: pinUvAuthParam}` (no subCommandParams; the MAC input is
/// `0xFF * 32 || 0x0D || 0x04`). The token must carry
/// [`crate::pin::Permissions::AUTHENTICATOR_CONFIG`].
///
/// **This is a persistent configuration change.** Timing and contactless
/// behavior depend on firmware. There is no config command to undo it.
/// Prefer [`enable_long_touch_for_reset_with_profile`] to check for a sensor
/// before authenticating. This controls CTAP reset only.
///
/// # Errors
/// See [`toggle_always_uv`].
pub fn enable_long_touch_for_reset(
    token: &PinToken,
    protocol: PinUvAuthProtocol,
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    let message = message(
        SUBCOMMAND_ENABLE_LONG_TOUCH_FOR_RESET,
        None,
        protocol,
        token,
    )?;
    select_then(&message, options, |response| typed(response, empty_payload))
        .map(Operation::requiring_physical_touch)
}

/// Enable the persistent reset touch policy only on hardware with a sensor.
/// Checks the device before computing token authentication or issuing SELECT.
/// See [`enable_long_touch_for_reset`] for wire format and persistence.
///
/// # Errors
/// Returns a capability error if physical touch or WebAuthn is unavailable,
/// plus the construction errors of [`enable_long_touch_for_reset`].
pub fn enable_long_touch_for_reset_with_profile(
    profile: &canokey_compat::DeviceProfile,
    token: &PinToken,
    protocol: PinUvAuthProtocol,
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    profile
        .capability(canokey_compat::Capability::TouchPolicy)
        .require()?;
    crate::for_profile(profile, || {
        enable_long_touch_for_reset(token, protocol, options)
    })
}
