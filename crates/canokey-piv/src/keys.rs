//! Key generation and import. All authentication and secrets are operation-owned.
use crate::*;
use canokey_protocol::{tlv::TlvWriter, ApduHeader, ExpectedLength};
use public_key::{curve_len, rsa_len};

/// Parameters owned by one key generation/import operation. Policy defaults are
/// left to firmware; choosing a policy explicitly never changes user PIN data.
#[derive(Clone, Copy, Debug)]
pub struct KeyParameters {
    /// Target asymmetric slot; management reference 9B is not accepted.
    pub slot: Slot,
    /// Semantic algorithm; extended algorithms need observed enabled wire IDs.
    pub algorithm: Algorithm,
    /// Explicit policy or firmware default.
    pub pin_policy: PinPolicy,
    /// Explicit policy or firmware default.
    pub touch_policy: TouchPolicy,
}
impl KeyParameters {
    /// Select firmware-default policies for the given slot and algorithm.
    pub fn new(slot: Slot, algorithm: Algorithm) -> Self {
        Self {
            slot,
            algorithm,
            pin_policy: PinPolicy::Default,
            touch_policy: TouchPolicy::Default,
        }
    }
}

/// Typed, owned private-key import material, redacted and wiped on drop.
/// Constructors check wire representation; RSA component consistency/primality is
/// the caller's responsibility. No PEM/PKCS#8 parsing or random generation occurs.
#[derive(Debug)]
pub struct PrivateKeyMaterial {
    algorithm: Algorithm,
    fields: SecretBytes,
}
impl PrivateKeyMaterial {
    pub(crate) fn input_len(&self) -> usize {
        self.fields.len()
    }
    /// Copy RSA CRT p, q, dP, dQ, qInv in that order, as unsigned big-endian values.
    /// Each must be nonzero and fit half the modulus width; values are left padded
    /// to that width. The implicit public exponent is 65537; callers must supply
    /// a key with that exponent. Unsupported RSA size or malformed components fail
    /// before device access. This does not prove mathematical consistency.
    pub fn rsa_crt(algorithm: Algorithm, components: [&[u8]; 5]) -> Result<Self, Error> {
        let width =
            rsa_len(algorithm).ok_or_else(|| Error::new(ErrorKind::UnsupportedAlgorithm))? / 2;
        let mut writer = TlvWriter::new(1400);
        for (index, value) in components.into_iter().enumerate() {
            if value.is_empty() || value.len() > width || value.iter().all(|b| *b == 0) {
                return Err(Error::new(ErrorKind::InvalidArgument));
            }
            let mut padded = SecretBytes::new(vec![0; width - value.len()]);
            padded.extend(value);
            writer.push(Tag::from_bytes(&[index as u8 + 1])?, padded.as_bytes())?;
        }
        Ok(Self {
            algorithm,
            fields: writer.into_bytes(),
        })
    }
    /// Copy a P-256, P-384, P-521, secp256k1 or SM2 scalar in fixed-width,
    /// unsigned big-endian encoding (32, 48, 66, 32 or 32 bytes respectively).
    /// RustCrypto checks that it is nonzero and below the curve order. Invalid
    /// scalar/length returns InvalidArgument; other curves return UnsupportedAlgorithm.
    pub fn ec_scalar(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        if curve_len(algorithm) != Some(bytes.len()) {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let valid = match algorithm {
            Algorithm::EccP256 => p256::SecretKey::from_slice(bytes).is_ok(),
            Algorithm::EccP384 => p384::SecretKey::from_slice(bytes).is_ok(),
            Algorithm::EccP521 => p521::SecretKey::from_slice(bytes).is_ok(),
            Algorithm::Secp256k1 => k256::SecretKey::from_slice(bytes).is_ok(),
            Algorithm::Sm2 => sm2::SecretKey::from_slice(bytes).is_ok(),
            _ => return Err(Error::new(ErrorKind::UnsupportedAlgorithm)),
        };
        if !valid {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        Self::field(algorithm, 0x06, bytes, bytes.len())
    }
    /// Copy a 32-byte Ed25519 seed (not an expanded 64-byte secret key).
    pub fn ed25519_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::Ed25519, 0x07, bytes, 32)
    }
    /// Copy a raw 32-byte RFC 7748 little-endian X25519 private input. Firmware
    /// performs scalar decoding/clamping; the library does not reverse its bytes.
    pub fn x25519_key(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::X25519, 0x08, bytes, 32)
    }
    /// Copy a 57-byte RFC 8032 Ed448 seed into PIV import tag 06.
    /// Other lengths return InvalidArgument.
    pub fn ed448_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::Ed448, 0x06, bytes, 57)
    }
    /// Copy a 56-byte RFC 7748 little-endian X448 scalar into PIV import tag 06.
    /// Other lengths return InvalidArgument.
    pub fn x448_key(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::X448, 0x06, bytes, 56)
    }
    /// Copy a 32-byte ML-DSA-65 seed, not an expanded secret key.
    pub fn mldsa65_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlDsa65, 0x09, bytes, 32)
    }
    /// Copy a 32-byte ML-DSA-44 seed into PIV import tag 09.
    /// Other lengths return InvalidArgument.
    pub fn mldsa44_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlDsa44, 0x09, bytes, 32)
    }
    /// Copy a 32-byte ML-DSA-87 seed into PIV import tag 09.
    /// Other lengths return InvalidArgument.
    pub fn mldsa87_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlDsa87, 0x09, bytes, 32)
    }
    /// Copy a 64-byte ML-KEM-768 seed in d || z order.
    pub fn mlkem768_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlKem768, 0x0a, bytes, 64)
    }
    /// Copy a 64-byte ML-KEM-512 seed in d || z order into PIV import tag 0A.
    /// Other lengths return InvalidArgument.
    pub fn mlkem512_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlKem512, 0x0a, bytes, 64)
    }
    /// Copy a 64-byte ML-KEM-1024 seed in d || z order into PIV import tag 0A.
    /// Other lengths return InvalidArgument.
    pub fn mlkem1024_seed(bytes: &[u8]) -> Result<Self, Error> {
        Self::field(Algorithm::MlKem1024, 0x0a, bytes, 64)
    }
    fn field(algorithm: Algorithm, tag: u8, bytes: &[u8], len: usize) -> Result<Self, Error> {
        if bytes.len() != len {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let mut writer = TlvWriter::new(len + 2);
        writer.push(Tag::from_bytes(&[tag])?, bytes)?;
        Ok(Self {
            algorithm,
            fields: writer.into_bytes(),
        })
    }
    /// Return the semantic algorithm without exposing secret bytes.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

#[derive(Clone, Copy)]
pub(crate) enum KeyIdPolicy {
    Observed,
    LegacyDefaults,
}

pub(crate) fn key_id(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
) -> Result<u8, Error> {
    key_id_with_policy(profile, slot, algorithm, KeyIdPolicy::Observed)
}

pub(crate) fn key_id_with_policy(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    policy: KeyIdPolicy,
) -> Result<u8, Error> {
    require(profile)?;
    profile.piv_slot_support(slot.reference()).require()?;
    match policy {
        KeyIdPolicy::Observed => profile.key_algorithm_support(algorithm),
        KeyIdPolicy::LegacyDefaults => profile.piv_sign_decrypt_algorithm_support(algorithm),
    }
    .require()?;
    profile
        .algorithm_wire_id(algorithm)
        .ok_or_else(|| Error::new(ErrorKind::CapabilityUnknown))
}
fn policies(
    profile: &DeviceProfile,
    policies: (PinPolicy, TouchPolicy),
    writer: &mut TlvWriter,
) -> Result<(), Error> {
    if matches!(policies.1, TouchPolicy::Always | TouchPolicy::Cached) {
        profile.capability(Capability::TouchPolicy).require()?;
    }
    if policies.0 != PinPolicy::Default || policies.1 != TouchPolicy::Default {
        profile.capability(Capability::Metadata).require()?;
    }
    if policies.0 != PinPolicy::Default {
        writer.push(Tag::from_bytes(&[0xaa])?, &[policies.0.wire()])?;
    }
    if policies.1 != TouchPolicy::Default {
        writer.push(Tag::from_bytes(&[0xab])?, &[policies.1.wire()])?;
    }
    Ok(())
}
pub(crate) fn key_command(
    ins: u8,
    p1: u8,
    p2: u8,
    data: SecretBytes,
    allow_extended: bool,
) -> LogicalCommand {
    let mut command = LogicalCommand::new(
        ApduHeader::new(0, ins, p1, p2),
        vec![],
        ExpectedLength::Absent,
    );
    command.data = data;
    command.allow_chaining = true;
    command.allow_extended = allow_extended;
    command
}
fn generated(
    algorithm: Algorithm,
    key_tag: u8,
    response: ResponseData,
    limit: usize,
) -> Result<PublicKey, Error> {
    response.ensure_success(Phase::Command)?;
    let mut reader = TlvReader::new(
        response.data.as_bytes(),
        TlvLimits {
            max_value_bytes: limit,
            ..Default::default()
        },
    );
    let field = reader
        .next()?
        .ok_or_else(|| Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing))?;
    if field.tag.value() != 0x7f49 || reader.next()?.is_some() {
        return Err(Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing));
    }
    PublicKey::from_tlv_with_key_tag(algorithm, field.value, limit, key_tag)
}
/// Select, authenticate management, and generate a key pair in the requested slot.
/// The private key remains on device; the result owns public fields and can encode
/// SPKI. Slot contents can change even if the response is lost or malformed, so
/// callers must invalidate key/certificate caches and never replay on I/O failure.
///
/// # Errors
/// Requires evidenced slot/algorithm/policies and management Access. Unknown
/// extension IDs, unsupported firmware, invalid replies and budgets fail explicitly.
/// Card generation is not assumed to update or remove any existing certificate.
pub fn generate_key(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    access: Access,
    options: OperationOptions,
) -> Result<Operation<PublicKey>, Error> {
    write::require_management(&access)?;
    let target = prepare_generate_key(profile, parameters, options)?;
    access::with_access(profile, access, target, options)
}

pub(crate) fn prepare_generate_key(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    options: OperationOptions,
) -> Result<Sequence<PublicKey>, Error> {
    let id = key_id(profile, parameters.slot, parameters.algorithm)?;
    prepare_generate_key_at(
        profile,
        parameters.algorithm,
        (id, parameters.slot.reference()),
        (parameters.pin_policy, parameters.touch_policy),
        options,
    )
}

pub(crate) fn prepare_generate_key_at(
    profile: &DeviceProfile,
    algorithm: Algorithm,
    target: (u8, u8),
    policy: (PinPolicy, TouchPolicy),
    options: OperationOptions,
) -> Result<Sequence<PublicKey>, Error> {
    let (id, reference) = target;
    let mut fields = TlvWriter::new(options.limits.max_input_bytes);
    fields.push(Tag::from_bytes(&[0x80])?, &[id])?;
    policies(profile, policy, &mut fields)?;
    let mut data = TlvWriter::new(options.limits.max_input_bytes);
    data.push(Tag::from_bytes(&[0xac])?, fields.into_bytes().as_bytes())?;
    let mut command = key_command(
        0x47,
        0,
        reference,
        data.into_bytes(),
        !profile.piv_requires_short_apdus(),
    );
    command.allow_chaining = false;
    let key_tag = public_key::field_tag(profile, algorithm);
    access::prepare(command, options, move |r| {
        generated(
            algorithm,
            key_tag,
            r,
            options.limits.max_total_response_bytes,
        )
    })
}
/// Select, authenticate management, and import caller-owned private material.
/// Material and KeyParameters algorithms must agree. The operation owns and wipes
/// all key bytes, including encoded/chained APDUs; caller copies remain the caller's
/// responsibility. Success returns Unchanged, but application key caches must change.
///
/// # Errors
/// Invalid material/parameters, unevidenced algorithms and budgets fail before
/// SELECT. Card/chaining errors stop immediately; partial writes are not rolled back.
pub fn import_key(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    material: PrivateKeyMaterial,
    access: Access,
    options: OperationOptions,
) -> Result<Operation<MutationResult>, Error> {
    write::require_management(&access)?;
    let target = prepare_import_key(profile, parameters, material, options)?;
    access::with_access(profile, access, target, options)
}

pub(crate) fn prepare_import_key(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    material: PrivateKeyMaterial,
    options: OperationOptions,
) -> Result<Sequence<MutationResult>, Error> {
    if material.algorithm != parameters.algorithm {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    let id = key_id(profile, parameters.slot, parameters.algorithm)?;
    prepare_import_key_at(
        profile,
        parameters.algorithm,
        (id, parameters.slot.reference()),
        (parameters.pin_policy, parameters.touch_policy),
        material,
        options,
    )
}

pub(crate) fn prepare_import_key_at(
    profile: &DeviceProfile,
    algorithm: Algorithm,
    target: (u8, u8),
    policies_value: (PinPolicy, TouchPolicy),
    material: PrivateKeyMaterial,
    options: OperationOptions,
) -> Result<Sequence<MutationResult>, Error> {
    if material.algorithm != algorithm {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    let (id, reference) = target;
    let mut policy = TlvWriter::new(options.limits.max_input_bytes);
    policies(profile, policies_value, &mut policy)?;
    let policy = policy.into_bytes();
    if material
        .fields
        .len()
        .checked_add(policy.len())
        .is_none_or(|n| n > options.limits.max_input_bytes)
    {
        return Err(Error::new(ErrorKind::LimitExceeded));
    }
    let mut fields = material.fields;
    fields.extend(policy.as_bytes());
    access::prepare(
        key_command(
            0xfe,
            id,
            reference,
            fields,
            !profile.piv_requires_short_apdus(),
        ),
        options,
        write::mutation,
    )
}

/// Require fresh, explicit absence before a managed key write.
/// This reads metadata without parsing an occupied key's algorithm or public key:
/// any successful status means occupied, including unknown/malformed key data.
/// The caller holds this transaction and management reservation through the write.
/// # Errors
/// Only an empty 6A82/6A88 response succeeds. Occupied slots return
/// ConditionsNotSatisfied; unsupported commands, malformed absence and other
/// failures block the write. Existing omits SELECT/authentication; this read
/// never mutates the card.
pub fn require_empty_key_slot(
    profile: &DeviceProfile,
    slot: Slot,
    access: Access,
    options: OperationOptions,
) -> Result<Operation<()>, Error> {
    profile.piv_slot_support(slot.reference()).require()?;
    let sequence = super::access::prepare(
        super::command::metadata(MetadataReference::Key(slot)),
        options,
        |response| {
            if response.status.is_success() {
                return Err(Error::new(ErrorKind::ConditionsNotSatisfied)
                    .at(canokey_protocol::Phase::Command));
            }
            if matches!(response.status.raw(), 0x6a82 | 0x6a88) && response.data.is_empty() {
                return Ok(());
            }
            if matches!(response.status.raw(), 0x6a82 | 0x6a88) {
                return Err(
                    Error::new(ErrorKind::InvalidResponse).at(canokey_protocol::Phase::Parsing)
                );
            }
            response.ensure_success(canokey_protocol::Phase::Command)
        },
    )?;
    crate::access::with_access(profile, access, sequence, options)
}
