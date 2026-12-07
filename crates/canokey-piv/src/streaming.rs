//! Explicit streaming modes; mode selection never depends implicitly on input size.
use crate::*;
use canokey_protocol::{operation::Continuation, tlv::TlvWriter};

/// Owned signing input. All message modes accept empty messages.
/// Firmware generates signing randomness.
#[derive(Debug)]
pub enum StreamingSignInput {
    /// Pure ML-DSA-65 with an empty context.
    MlDsa65(SecretBytes),
    /// Pure ML-DSA-44 with an empty context on 4.0.x firmware.
    /// The owned bytes are the full message, including an empty message.
    MlDsa44(SecretBytes),
    /// Pure ML-DSA-87 with an empty context on 4.0.x firmware.
    MlDsa87(SecretBytes),
    /// Pure ML-DSA with an explicit context on 4.0.x firmware.
    MlDsaWithContext {
        /// ML-DSA-44, ML-DSA-65 or ML-DSA-87.
        algorithm: Algorithm,
        /// Full message.
        message: SecretBytes,
        /// Application context of up to 255 bytes.
        context: Vec<u8>,
    },
    /// Sign an externally computed FIPS 204 message representative on 4.0.x.
    MlDsaExternalMu {
        /// ML-DSA-44, ML-DSA-65 or ML-DSA-87.
        algorithm: Algorithm,
        /// Exactly 64 bytes of μ, computed by the caller.
        mu: SecretBytes,
    },
    /// Randomized Ed25519 using firmware's explicit FF mode. Signatures verify as
    /// Ed25519 but are not deterministic. This is not Ed25519ph or Ed25519ctx.
    Ed25519Randomized(SecretBytes),
    /// Pure Ed448 with an empty context and a randomized nonce on 4.0.x.
    Ed448Randomized(SecretBytes),
    /// SM2: firmware computes SM3(ZA || message) using the selected key and ID.
    Sm2 {
        /// Full message, including an empty message.
        message: SecretBytes,
        /// Optional 1..=32 byte identity. None requests the firmware default
        /// (the ASCII identity 1234567812345678); Some(empty) is invalid.
        user_id: Option<Vec<u8>>,
    },
}
impl StreamingSignInput {
    /// Semantic key algorithm, independent of the streaming wire-mode selector.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::MlDsa65(_) => Algorithm::MlDsa65,
            Self::MlDsa44(_) => Algorithm::MlDsa44,
            Self::MlDsa87(_) => Algorithm::MlDsa87,
            Self::MlDsaWithContext { algorithm, .. } | Self::MlDsaExternalMu { algorithm, .. } => {
                *algorithm
            }
            Self::Ed25519Randomized(_) => Algorithm::Ed25519,
            Self::Ed448Randomized(_) => Algorithm::Ed448,
            Self::Sm2 { .. } => Algorithm::Sm2,
        }
    }
    pub(crate) fn input_len(&self) -> usize {
        match self {
            Self::MlDsa44(m)
            | Self::MlDsa65(m)
            | Self::MlDsa87(m)
            | Self::Ed25519Randomized(m)
            | Self::Ed448Randomized(m) => m.len(),
            Self::MlDsaWithContext {
                message, context, ..
            } => message.len().saturating_add(context.len()),
            Self::MlDsaExternalMu { mu, .. } => mu.len(),
            Self::Sm2 { message, user_id } => message
                .len()
                .saturating_add(user_id.as_ref().map_or(0, Vec::len)),
        }
    }
}
/// Sign an owned message or external ML-DSA representative using an explicit mode.
/// Selects PIV, applies Access once, and streams the message under that selection.
/// SM2 always starts with a chained prefix, even for empty/small messages. Results
/// retain raw ML-DSA/EdDSA or P1363 SM2 encoding, with EC conversion getters.
///
/// # Errors
/// Requires evidenced firmware and observed enabled algorithm IDs. Invalid
/// SM2 IDs, ML-DSA input formats, host budgets or a TLV body larger than
/// 65535 bytes fail before SELECT. ML-DSA context and external μ require 4.0.x.
/// Intermediate acknowledgements must be empty 9000; failures/cancellation stop
/// without replay. Cancellation is local; the caller must isolate/drain pending I/O.
pub fn sign_streaming(
    profile: &DeviceProfile,
    slot: Slot,
    input: StreamingSignInput,
    access: Access,
    options: OperationOptions,
) -> Result<Operation<Signature>, Error> {
    let target = prepare_sign_streaming(profile, slot, input, options)?;
    access::with_access(profile, access, target, options)
}

pub(crate) struct StreamingMachine {
    prefix: Option<LogicalCommand>,
    awaiting_prefix: bool,
    target: Sequence<Signature>,
}
impl Machine<Signature> for StreamingMachine {
    fn next(&mut self, response: Option<ResponseData>) -> Result<Action<Signature>, Error> {
        if let Some(prefix) = self.prefix.take() {
            self.awaiting_prefix = true;
            return Ok(Action::Command(prefix));
        }
        if self.awaiting_prefix {
            let response = response.ok_or_else(|| Error::new(ErrorKind::ProtocolViolation))?;
            response.ensure_success(Phase::Conversation)?;
            if !response.data.is_empty() {
                return Err(Error::new(ErrorKind::ProtocolViolation).at(Phase::Conversation));
            }
            self.awaiting_prefix = false;
            self.target.next(None)
        } else {
            self.target.next(response)
        }
    }
}
pub(crate) fn prepare_sign_streaming(
    profile: &DeviceProfile,
    slot: Slot,
    input: StreamingSignInput,
    options: OperationOptions,
) -> Result<StreamingMachine, Error> {
    options.validate()?;
    let algorithm = input.algorithm();
    profile.streaming_signing_support(algorithm).require()?;
    let id = keys::key_id(profile, slot, algorithm)?;
    let id = if matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ed448) {
        0xff
    } else {
        id
    };
    if input.input_len() > options.limits.max_input_bytes.min(MAX_STREAMING_MESSAGE) {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    let mut inner = TlvWriter::new(options.limits.max_input_bytes.min(65535));
    if let StreamingSignInput::Sm2 {
        user_id: Some(id), ..
    } = &input
    {
        if id.is_empty() || id.len() > 32 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        inner.push(Tag::from_bytes(&[0x80])?, id)?;
    }
    inner.push(Tag::from_bytes(&[0x82])?, &[])?;
    let (tag, input) = match input {
        StreamingSignInput::MlDsa44(message)
        | StreamingSignInput::MlDsa65(message)
        | StreamingSignInput::MlDsa87(message)
        | StreamingSignInput::Ed25519Randomized(message)
        | StreamingSignInput::Ed448Randomized(message)
        | StreamingSignInput::Sm2 { message, .. } => (0x81, message),
        StreamingSignInput::MlDsaWithContext {
            message, context, ..
        } => {
            check_mldsa_mode(profile, algorithm)?;
            if context.len() > 255 {
                return Err(Error::new(ErrorKind::InvalidArgument));
            }
            inner.push(Tag::from_bytes(&[0x87])?, &context)?;
            (0x81, message)
        }
        StreamingSignInput::MlDsaExternalMu { mu, .. } => {
            check_mldsa_mode(profile, algorithm)?;
            if mu.len() != 64 {
                return Err(Error::new(ErrorKind::InvalidArgument));
            }
            (0x88, mu)
        }
    };
    inner.push(Tag::from_bytes(&[tag])?, input.as_bytes())?;
    let mut outer = TlvWriter::new(options.limits.max_input_bytes);
    outer.push(Tag::from_bytes(&[0x7c])?, inner.into_bytes().as_bytes())?;
    let bytes = outer.into_bytes();
    let (prefix, data) = if algorithm == Algorithm::Sm2 {
        // Firmware selects full-message SM2 only on a chained first frame. Send
        // just the outer tag, so an empty message cannot finish on that frame.
        let mut prefix = keys::key_command(
            0x87,
            id,
            slot.reference(),
            SecretBytes::new(vec![0x7c]),
            false,
        );
        prefix.header.cla = 0x10;
        prefix.allow_chaining = false;
        prefix.continuation = Continuation::None;
        canokey_protocol::operation::validate_command(&prefix, options)?;
        (
            Some(prefix),
            SecretBytes::new(bytes.as_bytes()[1..].to_vec()),
        )
    } else {
        (None, bytes)
    };
    let command = keys::key_command(0x87, id, slot.reference(), data, false);
    let encoding = if algorithm == Algorithm::Sm2 {
        SignatureEncoding::P1363
    } else {
        SignatureEncoding::Raw
    };
    Ok(StreamingMachine {
        prefix,
        awaiting_prefix: false,
        target: access::prepare(command, options, move |r| {
            private::parse_signature(
                algorithm,
                encoding,
                r,
                options.limits.max_total_response_bytes,
            )
        })?,
    })
}

fn check_mldsa_mode(profile: &DeviceProfile, algorithm: Algorithm) -> Result<(), Error> {
    if !matches!(
        algorithm,
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
    ) {
        return Err(Error::new(ErrorKind::UnsupportedAlgorithm));
    }
    if !profile.piv_uses_new_pqc_tags() {
        return Err(Error::new(ErrorKind::UnsupportedFeature));
    }
    Ok(())
}
