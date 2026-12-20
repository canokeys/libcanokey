//! Additive profile queries. No connection state is kept in the ABI.
use super::*;
use canokey::{ConnectionMedium, DeviceKind, Evidence};

/// Write a CNK_DEVICE_* family code. Unknown names remain available through
/// cnk_profile_model_copy. This value is independent of firmware product IDs.
///
/// # Safety
/// Follow the crate pointer contract. The profile must be live without a
/// concurrent free. The non-null writable output must not alias the profile.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_device_kind(profile: *const CnkProfile, out: *mut u32) -> u32 {
    guard(|| {
        let (Some(profile), Some(out)) = (profile.as_ref(), out.as_mut()) else {
            return ARG;
        };
        *out = match profile.0.kind() {
            DeviceKind::Dev => 1,
            DeviceKind::Canary => 2,
            DeviceKind::Nano => 3,
            DeviceKind::Air => 4,
            _ => 0,
        };
        OK
    })
}

/// Write CNK_SUPPORT_* and CNK_EVIDENCE_* for a CNK_CAP_* query.
/// Unknown query codes return CNK_INVALID_ARGUMENT.
///
/// # Safety
/// Follow the crate pointer contract. The profile must remain live without
/// concurrent free. Outputs must be non-null, writable and disjoint.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_capability(
    profile: *const CnkProfile,
    feature: u32,
    support: *mut u32,
    evidence: *mut u32,
) -> u32 {
    guard(|| {
        let (Some(profile), Some(support), Some(evidence)) =
            (profile.as_ref(), support.as_mut(), evidence.as_mut())
        else {
            return ARG;
        };
        let capability = match feature {
            1 => Capability::Usb,
            2 => Capability::Nfc,
            3 => Capability::NfcPowerOnPresence,
            4 => Capability::PhysicalTouch,
            5 => Capability::Led,
            6 => Capability::AdminNfc,
            7 => Capability::AdminLed,
            8 => Capability::AdminNdef,
            9 => Capability::AdminNdefReadOnly,
            10 => Capability::AdminWebUsb,
            11 => Capability::AdminKeymap,
            12 => Capability::AdminPassConfig,
            13 => Capability::AdminPassReset,
            14 => Capability::AdminCtapReset,
            15 => Capability::AdminNdefReset,
            16 => Capability::AdminOathReset,
            17 => Capability::AdminOpenPgpReset,
            18 => Capability::AdminPivReset,
            19 => Capability::AdminFactoryReset,
            20 => Capability::Oath,
            21 => Capability::OathSerial,
            22 => Capability::OathSetDefault,
            23 => Capability::OathChallengeResponse,
            24 => Capability::Ndef,
            25 => Capability::WebAuthn,
            26 => Capability::OpenPgp,
            27 => Capability::Piv,
            28 => Capability::AdminKeyboard,
            29 => Capability::AdminKeyboardReturn,
            30 => Capability::AdminPublicNfcStatus,
            31 => Capability::TouchPolicy,
            _ => return ARG,
        };
        let status = profile.0.capability(capability);
        *support = match status.support {
            Support::Unknown => 0,
            Support::Supported => 1,
            Support::Unsupported => 2,
        };
        *evidence = match status.evidence {
            Evidence::Observed => 1,
            Evidence::FirmwareMatrix => 2,
            Evidence::LatestKnownFallback => 3,
            Evidence::HardwareMatrix => 4,
        };
        OK
    })
}

/// Write the modifiable Admin configuration byte 5 mask. Returns a protocol
/// error if firmware lacks the layout or support is unknown.
///
/// # Safety
/// Keep the profile live without concurrent free. Supply a non-null writable
/// output and optional versioned error, disjoint per the crate contract.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_admin_feature_mask(
    profile: *const CnkProfile,
    out: *mut u8,
    error: *mut CnkError,
) -> u32 {
    guard(|| {
        if let Err(code) = clear_error(error) {
            return code;
        }
        let (Some(profile), Some(out)) = (profile.as_ref(), out.as_mut()) else {
            return ARG;
        };
        match profile.0.admin_feature_mask() {
            Ok(mask) => {
                *out = mask;
                OK
            }
            Err(e) => failure(e, error),
        }
    })
}

/// Copy a profile with an explicit CNK_MEDIUM_* card link. Impossible links
/// fail with UnsupportedFeature. Release each snapshot with cnk_profile_free.
///
/// # Safety
/// Follow the crate contract. The profile must stay live without concurrent
/// free. Output must be non-null, writable and disjoint from the input and
/// optional versioned error.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_with_medium(
    profile: *const CnkProfile,
    medium: u32,
    out: *mut *mut CnkProfile,
    error: *mut CnkError,
) -> u32 {
    copy_profile(profile, out, error, |p| {
        p.with_medium(match medium {
            0 => ConnectionMedium::Unknown,
            1 => ConnectionMedium::Usb,
            2 => ConnectionMedium::Nfc,
            _ => return Err(Error::new(ErrorKind::InvalidArgument)),
        })
    })
}

/// Copy a profile with NDEF enablement and feature bits observed in modern
/// Admin READ CONFIG bytes 3 and 5. Release both profiles independently.
/// Unsupported or unknown layouts return a protocol error.
///
/// # Safety
/// Follow the crate contract. Keep the profile live without concurrent free.
/// Output must be non-null, writable and disjoint from inputs and optional error.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_with_applet_configuration(
    profile: *const CnkProfile,
    ndef_enabled: u8,
    features: u8,
    out: *mut *mut CnkProfile,
    error: *mut CnkError,
) -> u32 {
    copy_profile(profile, out, error, |p| {
        if ndef_enabled > 1 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        p.with_applet_configuration(ndef_enabled != 0, features)
    })
}

/// Narrow the build's available byte 5 switches. Pass only confirmed build
/// evidence, never current switch states. Bits outside 0x3f are invalid.
///
/// # Safety
/// Follow the crate pointer contract. Keep the profile live without concurrent
/// free. Supply a disjoint writable output and optional versioned error. Release
/// the independent result with cnk_profile_free.
#[no_mangle]
pub unsafe extern "C" fn cnk_profile_with_available_features(
    profile: *const CnkProfile,
    mask: u8,
    out: *mut *mut CnkProfile,
    error: *mut CnkError,
) -> u32 {
    copy_profile(profile, out, error, |p| p.with_available_features(mask))
}

pub(super) unsafe fn copy_profile(
    profile: *const CnkProfile,
    out: *mut *mut CnkProfile,
    error: *mut CnkError,
    copy: impl FnOnce(&DeviceProfile) -> Result<DeviceProfile, Error>,
) -> u32 {
    guard(|| {
        if out.is_null() {
            return ARG;
        }
        ptr::write(out, ptr::null_mut());
        if let Err(code) = clear_error(error) {
            return code;
        }
        let Some(profile) = profile.as_ref() else {
            return ARG;
        };
        match copy(&profile.0) {
            Ok(p) => {
                ptr::write(out, Box::into_raw(Box::new(CnkProfile(p))));
                OK
            }
            Err(e) if e.kind == ErrorKind::InvalidArgument => ARG,
            Err(e) => failure(e, error),
        }
    })
}
