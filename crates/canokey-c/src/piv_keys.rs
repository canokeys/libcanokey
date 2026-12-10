//! Copied key/metadata descriptors and result projections.
use super::*;
use piv_mutation::{piv_access, piv_options, slot};

// Keep these semantic codes in sync with CNK_ALGORITHM_* in canokey.h.
pub(super) const ALGORITHM_CODES: [(u32, piv::Algorithm); 19] = [
    (1, piv::Algorithm::Rsa1024),
    (2, piv::Algorithm::Rsa2048),
    (3, piv::Algorithm::Rsa3072),
    (4, piv::Algorithm::Rsa4096),
    (5, piv::Algorithm::EccP256),
    (6, piv::Algorithm::EccP384),
    (7, piv::Algorithm::EccP521),
    (8, piv::Algorithm::Secp256k1),
    (9, piv::Algorithm::Sm2),
    (10, piv::Algorithm::Ed25519),
    (11, piv::Algorithm::X25519),
    (12, piv::Algorithm::MlDsa65),
    (13, piv::Algorithm::MlKem768),
    (14, piv::Algorithm::MlDsa44),
    (15, piv::Algorithm::MlKem512),
    (16, piv::Algorithm::MlDsa87),
    (17, piv::Algorithm::MlKem1024),
    (18, piv::Algorithm::Ed448),
    (19, piv::Algorithm::X448),
];

pub(super) fn algorithm(value: u32) -> Result<piv::Algorithm, u32> {
    ALGORITHM_CODES
        .into_iter()
        .find_map(|(code, algorithm)| (code == value).then_some(algorithm))
        .ok_or(ARG)
}

pub(super) fn algorithm_code(value: piv::Algorithm) -> u32 {
    ALGORITHM_CODES
        .into_iter()
        .find_map(|(code, algorithm)| (algorithm == value).then_some(code))
        .expect("PIV algorithm must have a C ABI code")
}

/// Copied key-generation/import parameters; uses CNK_ALGORITHM_* constants.
#[repr(C)]
pub struct CnkKeyParameters {
    /// Supported prefix size in bytes.
    pub struct_size: u32,
    /// PIV slot reference (9A/9C/9D/9E or retired 82..95).
    pub slot: u32,
    /// Semantic algorithm code, never a configurable wire ID.
    pub algorithm: u32,
    /// CNK_KEY_PIN_* policy.
    pub pin_policy: u32,
    /// CNK_KEY_TOUCH_* policy.
    pub touch_policy: u32,
}
pub(super) unsafe fn parameters(p: *const CnkKeyParameters) -> Result<piv::KeyParameters, u32> {
    let p = p.as_ref().ok_or(ARG)?;
    if p.struct_size < std::mem::size_of::<CnkKeyParameters>() as u32 {
        return Err(ARG);
    }
    Ok(piv::KeyParameters {
        slot: slot(p.slot)?,
        algorithm: algorithm(p.algorithm)?,
        pin_policy: match p.pin_policy {
            0 => piv::PinPolicy::Default,
            1 => piv::PinPolicy::Never,
            2 => piv::PinPolicy::Once,
            3 => piv::PinPolicy::Always,
            _ => return Err(ARG),
        },
        touch_policy: match p.touch_policy {
            0 => piv::TouchPolicy::Default,
            1 => piv::TouchPolicy::Never,
            2 => piv::TouchPolicy::Always,
            3 => piv::TouchPolicy::Cached,
            _ => return Err(ARG),
        },
    })
}
/// Readable input byte span, copied by its consuming constructor.
#[repr(C)]
pub struct CnkBytes {
    /// Readable bytes; NULL is permitted only for an empty range.
    pub data: *const u8,
    /// Byte length.
    pub len: usize,
}
pub(super) unsafe fn material(
    algorithm: piv::Algorithm,
    components: *const CnkBytes,
    count: usize,
    error: *mut CnkError,
) -> Result<piv::PrivateKeyMaterial, u32> {
    use piv::Algorithm::*;
    let rsa = matches!(algorithm, Rsa1024 | Rsa2048 | Rsa3072 | Rsa4096);
    if components.is_null() || count != if rsa { 5 } else { 1 } {
        return Err(ARG);
    }
    let parts = slice::from_raw_parts(components, count);
    let mut values = Vec::with_capacity(count);
    for p in parts {
        if p.len > 256 {
            return Err(ARG);
        }
        values.push(bytes(p.data, p.len)?);
    }
    let result = if rsa {
        piv::PrivateKeyMaterial::rsa_crt(
            algorithm,
            [values[0], values[1], values[2], values[3], values[4]],
        )
    } else {
        match algorithm {
            EccP256 | EccP384 | EccP521 | Secp256k1 | Sm2 => {
                piv::PrivateKeyMaterial::ec_scalar(algorithm, values[0])
            }
            Ed25519 => piv::PrivateKeyMaterial::ed25519_seed(values[0]),
            X25519 => piv::PrivateKeyMaterial::x25519_key(values[0]),
            Ed448 => piv::PrivateKeyMaterial::ed448_seed(values[0]),
            X448 => piv::PrivateKeyMaterial::x448_key(values[0]),
            MlDsa65 => piv::PrivateKeyMaterial::mldsa65_seed(values[0]),
            MlKem768 => piv::PrivateKeyMaterial::mlkem768_seed(values[0]),
            MlDsa44 => piv::PrivateKeyMaterial::mldsa44_seed(values[0]),
            MlKem512 => piv::PrivateKeyMaterial::mlkem512_seed(values[0]),
            MlDsa87 => piv::PrivateKeyMaterial::mldsa87_seed(values[0]),
            MlKem1024 => piv::PrivateKeyMaterial::mlkem1024_seed(values[0]),
            _ => return Err(failure(Error::new(ErrorKind::UnsupportedAlgorithm), error)),
        }
    };
    result.map_err(|e| failure(e, error))
}
/// Construct an authenticated key generation; use public-key copy getters after DONE.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile, params, auth and nested
/// ranges must be readable/non-NULL; out writable/non-NULL. Optional opts/error
/// must be valid structs. All inputs are copied; free the resulting handle once.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_generate_key_new(
    profile: *const CnkProfile,
    params: *const CnkKeyParameters,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        piv::generate_key(
            &profile.as_ref().ok_or(ARG)?.0,
            parameters(params)?,
            piv_access(auth, opts, error)?,
            piv_options(opts)?,
        )
        .map(Inner::PublicKey)
        .map_err(|e| failure(e, error))
    })
}
/// Import copied private components. RSA needs five spans p/q/dP/dQ/qInv with
/// implicit e=65537; other algorithms need one scalar/seed span. No PKCS#8 parsing.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile/params are live/non-NULL;
/// optional auth/nested ranges are readable; components cover count valid spans.
/// out must be writable/non-NULL; optional opts/error must be valid structs.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_import_key_new(
    profile: *const CnkProfile,
    params: *const CnkKeyParameters,
    components: *const CnkBytes,
    count: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let params = parameters(params)?;
        piv::import_key(
            &profile.as_ref().ok_or(ARG)?.0,
            params,
            material(params.algorithm, components, count, error)?,
            piv_access(auth, opts, error)?,
            piv_options(opts)?,
        )
        .map(Inner::Mutation)
        .map_err(|e| failure(e, error))
    })
}
/// Query one metadata record. reference accepts key slots, 80 PIN, 81 PUK or 9B.
/// Raw bytes and typed metadata/public-key getters are available after completion.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// optional auth/opts/error and nested ranges must be valid. out must be writable/
/// non-NULL. Inputs are copied; free the returned operation exactly once.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_get_metadata_new(
    profile: *const CnkProfile,
    reference: u32,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let reference = match reference {
            0x80 => piv::MetadataReference::Pin,
            0x81 => piv::MetadataReference::Puk,
            0x9b => piv::MetadataReference::Management,
            n => piv::MetadataReference::Key(slot(n)?),
        };
        piv::get_metadata(
            &profile.as_ref().ok_or(ARG)?.0,
            reference,
            piv_access(auth, opts, error)?,
            piv_options(opts)?,
        )
        .map(Inner::Metadata)
        .map_err(|e| failure(e, error))
    })
}
/// Read algorithm configuration with optional copied explicit authentication.
/// Result bytes retain the complete observed configuration, including its enable flag.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// optional auth/opts/error and nested ranges must be valid. out must be writable/
/// non-NULL. All inputs are copied; free the resulting handle once.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_read_algorithm_config_new(
    profile: *const CnkProfile,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        piv::read_algorithm_config(
            &profile.as_ref().ok_or(ARG)?.0,
            piv_access(auth, opts, error)?,
            piv_options(opts)?,
        )
        .map(Inner::AlgorithmConfig)
        .map_err(|e| failure(e, error))
    })
}
pub(super) unsafe fn piv_input(
    data: *const u8,
    len: usize,
    options: OperationOptions,
    error: *mut CnkError,
) -> Result<SecretBytes, u32> {
    if len > options.limits.max_input_bytes {
        return Err(failure(Error::new(ErrorKind::LimitExceeded), error));
    }
    Ok(SecretBytes::new(bytes(data, len)?.to_vec()))
}

const PIV_ALLOW_LEGACY_DEFAULT_IDS: u32 = 4;

unsafe fn private_options(
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    error: *mut CnkError,
) -> Result<(OperationOptions, piv::Access, bool), u32> {
    let mut allow_legacy_defaults = false;
    let mut projected;
    let opts = if opts.is_null() {
        opts
    } else {
        if (*opts).struct_size < std::mem::size_of::<CnkOptions>() as u32 {
            return Err(ARG);
        }
        projected = *opts;
        allow_legacy_defaults = projected.flags & PIV_ALLOW_LEGACY_DEFAULT_IDS != 0;
        projected.flags &= !PIV_ALLOW_LEGACY_DEFAULT_IDS;
        &projected
    };
    Ok((
        piv_options(opts)?,
        piv_access(auth, opts, error)?,
        allow_legacy_defaults,
    ))
}

/// Sign an owned input: kind is CNK_SIGN_RSA_BLOCK, CNK_SIGN_DIGEST or CNK_SIGN_MESSAGE.
/// RSA padding, digest computation and transport are caller responsibilities.
/// CNK_PIV_ALLOW_LEGACY_DEFAULT_IDS permits an attempt using recognized legacy
/// RSA-3072/4096 or Ed25519 IDs when configuration is unobserved. The caller
/// must establish the slot's key. Card rejections retain the original status word.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// data must cover len bytes. Optional auth/opts/error and nested ranges must be
/// valid; out must be writable/non-NULL. All inputs are copied before return.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_sign_new(
    profile: *const CnkProfile,
    reference: u32,
    key_algorithm: u32,
    kind: u32,
    data: *const u8,
    len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let (options, access, allow_legacy_defaults) = private_options(auth, opts, error)?;
        let data = piv_input(data, len, options, error)?;
        let input = match kind {
            1 => piv::SignInput::RsaEncodedBlock(data),
            2 => piv::SignInput::Digest(data),
            3 => piv::SignInput::Message(data),
            _ => return Err(ARG),
        };
        let sign = if allow_legacy_defaults {
            piv::sign_with_legacy_defaults
        } else {
            piv::sign
        };
        sign(
            &profile.as_ref().ok_or(ARG)?.0,
            slot(reference)?,
            algorithm(key_algorithm)?,
            input,
            access,
            options,
        )
        .map(Inner::Signature)
        .map_err(|e| failure(e, error))
    })
}
/// Perform raw RSA decryption; result bytes are the modulus-sized block, without unpadding.
/// CNK_PIV_ALLOW_LEGACY_DEFAULT_IDS has the same slot and status requirements as
/// [`cnk_piv_sign_new`] and permits only RSA fallback IDs here.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// data must cover len readable bytes; optional auth/opts/error and nested ranges
/// must be valid. out must be writable/non-NULL; all inputs are copied.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_decrypt_new(
    profile: *const CnkProfile,
    reference: u32,
    key_algorithm: u32,
    data: *const u8,
    len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let (options, access, allow_legacy_defaults) = private_options(auth, opts, error)?;
        let decrypt = if allow_legacy_defaults {
            piv::decrypt_with_legacy_defaults
        } else {
            piv::decrypt
        };
        decrypt(
            &profile.as_ref().ok_or(ARG)?.0,
            slot(reference)?,
            algorithm(key_algorithm)?,
            piv_input(data, len, options, error)?,
            access,
            options,
        )
        .map(Inner::Object)
        .map_err(|e| failure(e, error))
    })
}
/// Derive a raw ECDH, X25519 or X448 shared secret from copied peer bytes without a KDF.
/// EC peers use uncompressed SEC1 on P-256/P-384/P-521/secp256k1; SM2 is excluded.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// peer must cover len readable bytes; optional auth/opts/error and nested ranges
/// must be valid. out must be writable/non-NULL. Free the returned handle once.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_derive_new(
    profile: *const CnkProfile,
    reference: u32,
    key_algorithm: u32,
    peer: *const u8,
    len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let options = piv_options(opts)?;
        if len > options.limits.max_input_bytes {
            return Err(failure(Error::new(ErrorKind::LimitExceeded), error));
        }
        piv::derive(
            &profile.as_ref().ok_or(ARG)?.0,
            slot(reference)?,
            algorithm(key_algorithm)?,
            bytes(peer, len)?.to_vec(),
            piv_access(auth, opts, error)?,
            options,
        )
        .map(Inner::Object)
        .map_err(|e| failure(e, error))
    })
}
/// Decapsulate an ML-KEM-768 ciphertext (1088 bytes) into a 32-byte shared secret.
/// The normal result-byte getter copies the secret. No KDF or sender authentication
/// is implied; invalid ciphertexts can produce an implicit-rejection secret.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// data must cover len readable bytes; optional auth/opts/error and nested ranges
/// must be valid. out must be writable/non-NULL; all inputs are copied.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_decapsulate_new(
    profile: *const CnkProfile,
    reference: u32,
    data: *const u8,
    len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    cnk_piv_decapsulate_with_algorithm_new(
        profile,
        reference,
        algorithm_code(piv::Algorithm::MlKem768),
        data,
        len,
        auth,
        opts,
        out,
        error,
    )
}
/// Select ML-KEM-512, -768 or -1024 (768, 1088 or 1568 ciphertext bytes).
/// Copies the inputs into an owned operation. The result-byte getter copies the
/// 32-byte shared secret. An unsupported algorithm or wrong length fails before I/O.
///
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live and data
/// must cover len readable bytes. Optional auth/opts/error and nested ranges
/// must be valid. out must be writable and non-NULL.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_decapsulate_with_algorithm_new(
    profile: *const CnkProfile,
    reference: u32,
    key_algorithm: u32,
    data: *const u8,
    len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let options = piv_options(opts)?;
        piv::decapsulate_with_algorithm(
            &profile.as_ref().ok_or(ARG)?.0,
            slot(reference)?,
            algorithm(key_algorithm)?,
            piv_input(data, len, options, error)?,
            piv_access(auth, opts, error)?,
            options,
        )
        .map(Inner::Object)
        .map_err(|e| failure(e, error))
    })
}
/// Copied metadata scalar fields. Presence flags distinguish absent values; raw
/// policy/origin/default bytes are retained, including unknown values.
#[repr(C)]
pub struct CnkMetadata {
    /// Supported output prefix size in bytes, initialized by the caller.
    pub struct_size: u32,
    /// CNK_METADATA_HAS_* bitmask.
    pub presence_flags: u32,
    /// Original on-wire algorithm byte.
    pub algorithm_id: u8,
    /// Original PIN policy byte.
    pub pin_policy: u8,
    /// Original touch policy byte.
    pub touch_policy: u8,
    /// Original origin byte.
    pub origin: u8,
    /// Original default-credential indicator byte.
    pub is_default: u8,
    /// Reported total retries.
    pub retries_total: u8,
    /// Reported remaining retries.
    pub retries_remaining: u8,
    /// Written as zero.
    pub reserved: u8,
}
/// Copy metadata scalars; unknown fields remain in the raw-byte getter.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; out must be writable/non-NULL with initialized struct_size.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_metadata(
    op: *const CnkOperation,
    out: *mut CnkMetadata,
) -> u32 {
    guard(|| {
        if out.is_null() || (*out).struct_size < std::mem::size_of::<CnkMetadata>() as u32 {
            return ARG;
        }
        let Some(op) = op.as_ref() else {
            return ARG;
        };
        if op.poisoned {
            return STATE;
        }
        let Inner::Metadata(inner) = &op.inner else {
            return TYPE;
        };
        let Ok(metadata) = inner.result() else {
            return STATE;
        };
        copy_metadata(metadata, out)
    })
}
unsafe fn public_key<'a>(op: *const CnkOperation) -> Result<&'a piv::PublicKey, u32> {
    let op = op.as_ref().ok_or(ARG)?;
    if op.poisoned {
        return Err(STATE);
    }
    match &op.inner {
        #[cfg(feature = "openpgp")]
        Inner::OpenPgp(op) => match op.result().map_err(|_| STATE)? {
            canokey::openpgp::Outcome::PublicKey(key) => Ok(key),
            _ => Err(TYPE),
        },
        Inner::PublicKey(op) => op.result().map_err(|_| STATE),
        Inner::Metadata(op) => op
            .result()
            .map_err(|_| STATE)?
            .fields()
            .public_key
            .as_ref()
            .ok_or(TYPE),
        _ => Err(TYPE),
    }
}
/// Copy public-key components or DER SPKI. field uses CNK_PUBLIC_* constants;
/// NULL buffer queries size and short buffers never partially copy. Applicable
/// to generated public keys and metadata with a decoded public key.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; len must be initialized/writable/non-NULL. A non-NULL buffer
/// must cover the incoming *len writable bytes and not overlap any input.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_public_key_copy(
    op: *const CnkOperation,
    field: u32,
    buffer: *mut u8,
    len: *mut usize,
) -> u32 {
    guard(|| {
        let key = match public_key(op) {
            Ok(key) => key,
            Err(code) => return code,
        };
        copy_public_key(key, field, buffer, len)
    })
}
/// Copy the semantic algorithm code for a public-key or signature result.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; out must be writable/non-NULL and not alias the operation.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_key_algorithm(
    op: *const CnkOperation,
    out: *mut u32,
) -> u32 {
    guard(|| {
        if out.is_null() {
            return ARG;
        }
        let Some(value) = op.as_ref() else {
            return ARG;
        };
        if value.poisoned {
            return STATE;
        }
        #[cfg(feature = "openpgp")]
        if let Inner::OpenPgp(inner) = &value.inner {
            match inner.result() {
                Ok(canokey::openpgp::Outcome::Signature { algorithm, .. }) => {
                    *out = algorithm_code(*algorithm);
                    return OK;
                }
                Err(_) => return STATE,
                _ => {}
            }
        }
        if let Inner::Signature(inner) = &value.inner {
            match inner.result() {
                Ok(s) => {
                    *out = algorithm_code(s.algorithm());
                    return OK;
                }
                Err(_) => return STATE,
            }
        }
        match public_key(op) {
            Ok(key) => {
                *out = algorithm_code(key.algorithm());
                OK
            }
            Err(code) => code,
        }
    })
}
/// Copy a signature in fixed-width P1363 encoding; raw/DER is in the byte getter.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; len must be writable/initialized/non-NULL; a non-NULL buffer
/// must cover the incoming *len bytes and not alias len or the operation.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_signature_p1363(
    op: *const CnkOperation,
    buffer: *mut u8,
    len: *mut usize,
) -> u32 {
    guard(|| {
        let Some(op) = op.as_ref() else {
            return ARG;
        };
        if op.poisoned {
            return STATE;
        }
        let Inner::Signature(inner) = &op.inner else {
            return TYPE;
        };
        let Ok(signature) = inner.result() else {
            return STATE;
        };
        match signature.to_p1363() {
            Ok(bytes) => copy(&bytes, buffer, len),
            Err(_) => TYPE,
        }
    })
}

/// Copy an EC signature as DER; the byte getter preserves the original encoding.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; len must be writable/initialized/non-NULL; a non-NULL buffer
/// must cover the incoming *len bytes and not alias len or the operation.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_signature_der(
    op: *const CnkOperation,
    buffer: *mut u8,
    len: *mut usize,
) -> u32 {
    guard(|| {
        let Some(op) = op.as_ref() else {
            return ARG;
        };
        if op.poisoned {
            return STATE;
        }
        let Inner::Signature(inner) = &op.inner else {
            return TYPE;
        };
        let Ok(signature) = inner.result() else {
            return STATE;
        };
        match signature.to_der() {
            Ok(bytes) => copy(&bytes, buffer, len),
            Err(_) => TYPE,
        }
    })
}

pub(super) unsafe fn copy_metadata(metadata: &piv::Metadata, out: *mut CnkMetadata) -> u32 {
    if out.is_null() || (*out).struct_size < std::mem::size_of::<CnkMetadata>() as u32 {
        return ARG;
    }
    let mut result = CnkMetadata {
        struct_size: (*out).struct_size,
        presence_flags: 0,
        algorithm_id: 0,
        pin_policy: 0,
        touch_policy: 0,
        origin: 0,
        is_default: 0,
        retries_total: 0,
        retries_remaining: 0,
        reserved: 0,
    };
    use piv::KnownOrUnknown::{Known, Unknown};
    let fields = metadata.fields();
    if let Some(id) = fields.algorithm_id {
        result.presence_flags |= 1;
        result.algorithm_id = id;
    }
    if let (Some(pin), Some(touch)) = (fields.pin_policy, fields.touch_policy) {
        result.presence_flags |= 2;
        result.pin_policy = match pin {
            Unknown(raw) => raw,
            Known(piv::PinPolicy::Default) => 0,
            Known(piv::PinPolicy::Never) => 1,
            Known(piv::PinPolicy::Once) => 2,
            Known(piv::PinPolicy::Always) => 3,
        };
        result.touch_policy = match touch {
            Unknown(raw) => raw,
            Known(piv::TouchPolicy::Default) => 0,
            Known(piv::TouchPolicy::Never) => 1,
            Known(piv::TouchPolicy::Always) => 2,
            Known(piv::TouchPolicy::Cached) => 3,
        };
    }
    if let Some(origin) = fields.origin {
        result.presence_flags |= 4;
        result.origin = match origin {
            Unknown(raw) => raw,
            Known(piv::KeyOrigin::NotPresent) => 0,
            Known(piv::KeyOrigin::Generated) => 1,
            Known(piv::KeyOrigin::Imported) => 2,
        };
    }
    if let Some(default) = fields.is_default {
        result.presence_flags |= 8;
        result.is_default = match default {
            Unknown(raw) => raw,
            Known(v) => u8::from(v),
        };
    }
    if let Some((total, remaining)) = fields.retries {
        result.presence_flags |= 16;
        result.retries_total = total;
        result.retries_remaining = remaining;
    }
    ptr::write(out, result);
    OK
}

pub(super) unsafe fn copy_public_key(
    key: &piv::PublicKey,
    field: u32,
    buffer: *mut u8,
    len: *mut usize,
) -> u32 {
    if field == 4 {
        return match key.to_spki_der() {
            Ok(der) => copy(&der, buffer, len),
            Err(_) => PROTOCOL,
        };
    }
    match (field, key) {
        (1, piv::PublicKey::Rsa { modulus, .. }) => copy(modulus, buffer, len),
        (2, piv::PublicKey::Rsa { exponent, .. }) => copy(exponent, buffer, len),
        (3, piv::PublicKey::Ec { point, .. }) => copy(point, buffer, len),
        (3, piv::PublicKey::Raw { bytes, .. }) => copy(bytes, buffer, len),
        (1..=3, _) => TYPE,
        _ => ARG,
    }
}

/// Copy the CNK_SIGNATURE_* encoding of a completed signature's original bytes.
/// # Safety
/// Follow the crate pointer/aliasing contract. op must be live without concurrent
/// mutation/free; out must be writable/non-NULL and not alias the operation.
#[no_mangle]
pub unsafe extern "C" fn cnk_operation_signature_encoding(
    op: *const CnkOperation,
    out: *mut u32,
) -> u32 {
    guard(|| {
        if out.is_null() {
            return ARG;
        }
        let Some(op) = op.as_ref() else {
            return ARG;
        };
        if op.poisoned {
            return STATE;
        }
        let Inner::Signature(inner) = &op.inner else {
            return TYPE;
        };
        let Ok(signature) = inner.result() else {
            return STATE;
        };
        *out = signature_encoding(signature);
        OK
    })
}
pub(super) fn signature_encoding(signature: &piv::Signature) -> u32 {
    match signature.encoding() {
        piv::SignatureEncoding::Raw => 1,
        piv::SignatureEncoding::Der => 2,
        piv::SignatureEncoding::P1363 => 3,
    }
}

pub(super) unsafe fn streaming_input(
    mode: u32,
    data: *const u8,
    len: usize,
    user_id: *const u8,
    user_id_len: usize,
    options: OperationOptions,
    error: *mut CnkError,
) -> Result<piv::StreamingSignInput, u32> {
    let max_id_len = match mode {
        3 => 32,
        7..=9 => 255,
        _ => 0,
    };
    if user_id_len > max_id_len || (max_id_len == 0 && !user_id.is_null()) {
        return Err(ARG);
    }
    let message = piv_input(data, len, options, error)?;
    match mode {
        1 => Ok(piv::StreamingSignInput::MlDsa65(message)),
        2 => Ok(piv::StreamingSignInput::Ed25519Randomized(message)),
        3 => Ok(piv::StreamingSignInput::Sm2 {
            message,
            user_id: if user_id.is_null() && user_id_len == 0 {
                None
            } else {
                if user_id_len == 0 {
                    return Err(ARG);
                }
                Some(bytes(user_id, user_id_len)?.to_vec())
            },
        }),
        4 => Ok(piv::StreamingSignInput::MlDsa44(message)),
        5 => Ok(piv::StreamingSignInput::MlDsa87(message)),
        6 => Ok(piv::StreamingSignInput::Ed448Randomized(message)),
        7..=12 => {
            let algorithm = match mode {
                7 | 10 => piv::Algorithm::MlDsa44,
                8 | 11 => piv::Algorithm::MlDsa65,
                _ => piv::Algorithm::MlDsa87,
            };
            if mode <= 9 {
                if message.len().saturating_add(user_id_len) > options.limits.max_input_bytes {
                    return Err(failure(Error::new(ErrorKind::LimitExceeded), error));
                }
                Ok(piv::StreamingSignInput::MlDsaWithContext {
                    algorithm,
                    message,
                    context: bytes(user_id, user_id_len)?.to_vec(),
                })
            } else {
                Ok(piv::StreamingSignInput::MlDsaExternalMu {
                    algorithm,
                    mu: message,
                })
            }
        }
        _ => Err(ARG),
    }
}
/// Sign an owned message or 64-byte ML-DSA external μ using CNK_STREAM_*.
/// Empty messages are supported. The optional user_id span carries the SM2
/// identity (1..=32 bytes or NULL/0 for the default) or the ML-DSA context
/// (0..=255 bytes) in the context modes.
/// # Safety
/// Follow the crate pointer/aliasing contract. profile must be live/non-NULL;
/// data/user_id must cover their lengths. Optional auth/opts/error and nested
/// ranges must be valid; out must be writable/non-NULL. Inputs are copied.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_sign_streaming_new(
    profile: *const CnkProfile,
    reference: u32,
    mode: u32,
    data: *const u8,
    len: usize,
    user_id: *const u8,
    user_id_len: usize,
    auth: *const CnkPivAccess,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let options = piv_options(opts)?;
        piv::sign_streaming(
            &profile.as_ref().ok_or(ARG)?.0,
            slot(reference)?,
            streaming_input(mode, data, len, user_id, user_id_len, options, error)?,
            piv_access(auth, opts, error)?,
            options,
        )
        .map(Inner::Signature)
        .map_err(|e| failure(e, error))
    })
}

/// Construct require empty key slot. Honors CNK_PIV_USE_EXISTING.
/// Inputs are copied; getters do not advance or retry the operation.
/// # Safety
/// Follow the crate pointer contract: profile is live, byte ranges readable,
/// out writable/non-NULL, and optional descriptors cover initialized prefixes.
#[no_mangle]
pub unsafe extern "C" fn cnk_piv_require_empty_key_slot_new(
    profile: *const CnkProfile,
    reference: u32,
    opts: *const CnkOptions,
    out: *mut *mut CnkOperation,
    error: *mut CnkError,
) -> u32 {
    create(out, error, || {
        let profile = &profile.as_ref().ok_or(ARG)?.0;
        let options = piv_options(opts)?;
        let access = piv_access(ptr::null(), opts, error)?;
        piv::require_empty_key_slot(profile, slot(reference)?, access, options)
            .map(Inner::Unit)
            .map_err(|e| failure(e, error))
    })
}
