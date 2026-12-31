//! Immutable CanoKey device profiles, capability evidence, and firmware rules.
//!
//! This crate normalizes device observations (firmware text, PIV application
//! version, algorithm configuration, discovery warnings) into a caller-owned,
//! immutable [`DeviceProfile`], and answers compatibility questions against a
//! firmware matrix covering historical releases and the 3.1.x/4.0.x series. Every answer
//! is a [`CapabilityStatus`] pairing a three-valued [`Support`] decision with
//! its [`Evidence`] provenance; `Unknown` is deliberately distinct from
//! `Unsupported`. It also defines semantic [`Algorithm`] identifiers,
//! firmware-version parsing ([`FirmwareVersion`]), and PIV wire-ID mappings.
//! The crate performs no device I/O: probing a card is the facade's job.
//!
//! Most applications should depend on the `canokey` facade crate, which probes
//! a device and builds a profile for you. Depend on `canokey-compat` directly
//! when you construct a [`DeviceProfile`] manually from observations you
//! obtained yourself, or when you need to inspect capability evidence without
//! the facade.
//!
//! The full compatibility model lives in `docs/design/api-design.md`
//! (section "Profiles and probing") in the repository.
#![deny(missing_docs)]
#![forbid(unsafe_code)]
mod device;
pub use canokey_protocol::ConnectionMedium;
use canokey_protocol::{Error, ErrorKind};
pub use device::{AppletFeature, DeviceCapabilities, DeviceKind};
/// Parsed actual CanoKey firmware version, separate from the PIV compatibility version.
/// This parser is deliberately not a full SemVer implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareVersion {
    /// Major firmware component.
    pub major: u16,
    /// Minor firmware component.
    pub minor: u16,
    /// Patch component; zero when the source has only major/minor.
    pub patch: u16,
    /// Original development/build suffix including its leading `-` or `+`.
    pub suffix: Option<String>,
}
impl FirmwareVersion {
    /// Parse two or three numeric u16 components, optional lowercase `v`, whitespace
    /// and an ASCII development/build suffix. Return `None` for an unrecognized form.
    ///
    /// ```
    /// use canokey_compat::FirmwareVersion;
    /// let version = FirmwareVersion::parse("v3.1-dev").unwrap();
    /// assert_eq!(version.patch, 0);
    /// assert_eq!(version.suffix.as_deref(), Some("-dev"));
    /// ```
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().strip_prefix('v').unwrap_or(text.trim());
        let at = text.find(['-', '+']).unwrap_or(text.len());
        let (numbers, suffix) = text.split_at(at);
        if !suffix.is_empty()
            && (suffix.len() == 1
                || !suffix.as_bytes()[1].is_ascii_alphanumeric()
                || !suffix[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b)))
        {
            return None;
        }
        let numbers: Vec<&str> = numbers.split('.').collect();
        if !(2..=3).contains(&numbers.len())
            || numbers
                .iter()
                .any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        Some(Self {
            major: numbers[0].parse().ok()?,
            minor: numbers[1].parse().ok()?,
            patch: numbers.get(2).unwrap_or(&"0").parse().ok()?,
            suffix: (!suffix.is_empty()).then(|| suffix.to_owned()),
        })
    }
    fn compatibility_base(&self) -> (u16, u16, u16) {
        // Patch releases in these series preserve the same protocol contract.
        // The common rules are shared by 3.1 and 4.0. Features introduced in
        // 4.0 check the actual series separately.
        match (self.major, self.minor) {
            (3, 1) | (4, 0) => (3, 1, 0),
            _ => (self.major, self.minor, self.patch),
        }
    }
}
/// PIV application major/minor/patch bytes; not the actual firmware version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PivApplicationVersion(
    /// Raw major, minor and patch bytes in that order.
    pub [u8; 3],
);
/// Three-valued capability result; Unknown must not be treated as Unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// Evidence permits the capability; individual operation constraints still apply.
    Supported,
    /// Evidence establishes that the capability is unavailable.
    Unsupported,
    /// Evidence is insufficient to authorize capability-dependent behavior.
    Unknown,
}
/// Source used to derive a capability decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// A directly observed response or recorded discovery outcome.
    Observed,
    /// A rule for a recognized firmware range or compatible series, including development builds.
    FirmwareMatrix,
    /// Hardware rule for the observed Admin model, including missing evidence.
    HardwareMatrix,
    /// Conservative stable behavior for firmware outside the recognized matrix.
    LatestKnownFallback,
}
/// A support decision paired with its provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityStatus {
    /// Availability of the queried feature.
    pub support: Support,
    /// Source supporting this decision, including Unknown decisions.
    pub evidence: Evidence,
}
impl CapabilityStatus {
    /// Require Supported before constructing a feature-dependent operation.
    ///
    /// # Errors
    /// Unsupported returns [`ErrorKind::UnsupportedFeature`]; Unknown returns
    /// [`ErrorKind::CapabilityUnknown`]. The two cases are intentionally distinct.
    pub fn require(self) -> Result<(), Error> {
        match self.support {
            Support::Supported => Ok(()),
            Support::Unsupported => Err(Error::new(ErrorKind::UnsupportedFeature)),
            Support::Unknown => Err(Error::new(ErrorKind::CapabilityUnknown)),
        }
    }
}
/// Semantic feature keys used by the current compatibility model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Physical USB interface.
    Usb,
    /// Physical NFC interface, independent of Admin switch support.
    Nfc,
    /// One-time NFC power-on user presence.
    NfcPowerOnPresence,
    /// Physical touch sensor.
    PhysicalTouch,
    /// Physical LED.
    Led,
    /// Explicit policies requiring physical touch.
    TouchPolicy,
    /// NDEF applet access with observed enablement applied.
    Ndef,
    /// WebAuthn applet access with observed enablement applied.
    WebAuthn,
    /// OATH keyboard binding, including the historical single-slot form.
    OathSetDefault,
    /// OATH serial read independent of PASS.
    OathSerial,
    /// LED configuration.
    AdminLed,
    /// NDEF enable switch.
    AdminNdef,
    /// NDEF read-only control, including 1.3.
    AdminNdefReadOnly,
    /// WebUSB landing-page control.
    AdminWebUsb,
    /// Keyboard layout and HID table commands.
    AdminKeymap,
    /// Admin reset of OpenPGP data.
    AdminOpenPgpReset,
    /// Admin reset of PIV data.
    AdminPivReset,
    /// Admin reset of OATH data.
    AdminOathReset,
    /// Admin reset of NDEF data.
    AdminNdefReset,
    /// Admin reset of CTAP data.
    AdminCtapReset,
    /// Admin reset of PASS data.
    AdminPassReset,
    /// Whole-device reset eligibility before card-enforced retries and presence.
    AdminFactoryReset,
    /// Baseline OpenPGP commands; individual features have separate gates.
    OpenPgp,
    /// OpenPGP constructed 65/6E/7A responses carry outer tags from 2.0.
    OpenPgpWrappedData,
    /// OpenPGP algorithm information FA exists from 1.6.1.
    OpenPgpAlgorithmInformation,
    /// OpenPGP FA has its outer tag from 3.1.
    OpenPgpWrappedAlgorithmInformation,
    /// Standard OpenPGP UIF objects and touch cache from 1.5.2.
    OpenPgpUif,
    /// OpenPGP configurable retries, resetting passwords, from 3.1.
    OpenPgpRetryReset,
    /// OpenPGP signs digests shorter than the curve width from 3.1.
    OpenPgpShortDigest,
    /// OpenPGP returns a bare ECDH secret rather than a point from 1.5.2.
    OpenPgpBareAgreement,
    /// OpenPGP Ed/X public-key responses have no stray trailing byte from 1.6.1.
    OpenPgpPublicKeyLengthFix,
    /// Baseline OATH commands; dialect and full responses have separate gates.
    Oath,
    /// OATH 1.3 instruction set, empty SELECT and TLV touch property.
    OathLegacy,
    /// Modern OATH instruction set, access validation, rename and SHA-512.
    OathModern,
    /// Full HMAC responses (older firmware only returns dynamic truncation).
    OathFullResponse,
    /// RENAME rejects an existing destination instead of creating duplicate names.
    OathRenameCollisionCheck,
    /// LIST/CalculateAll continuation no longer drops exact-buffer-fit records.
    OathReliablePagination,
    /// OATH SET DEFAULT accepts two touch slots and an append-enter flag from
    /// 3.0.0. Older firmware accepts only the single-slot, no-enter form.
    OathSetDefaultSlots,
    /// PASS HMAC-SHA1 challenge-response without OATH access validation.
    OathChallengeResponse,
    /// Baseline Admin commands; layouts and newer commands have separate gates.
    Admin,
    /// Compatibility query requiring both AdminNdef and AdminWebUsb.
    AdminNdefWebUsb,
    /// Admin keyboard interface switch, removed in 3.0.
    AdminKeyboard,
    /// Admin keyboard-return switch from 1.6.2, removed in 3.0.
    AdminKeyboardReturn,
    /// Admin PIV extension enable switch in 2.x (40/07); not PIV EE.
    AdminLegacyPivExtensions,
    /// Admin 09 configures OpenPGP touch on 1.3; it resets CTAP on 3.x.
    AdminLegacyOpenPgpTouch,
    /// Compatibility query requiring both AdminCtapReset and AdminPassReset.
    AdminCtapPassReset,
    /// Admin PASS configuration read/write (INS 43/44), introduced in 3.0.0.
    /// Both commands require Admin PIN authorization.
    AdminPassConfig,
    /// Vendor NFC switch introduced in 3.0.
    AdminNfc,
    /// Reading NFC status without Admin PIN from 3.0.1.
    AdminPublicNfcStatus,
    /// Public Admin configuration and flash reads on 3.1.x and 4.0.x.
    AdminPublicConfiguration,
    /// Applet usage, core commit and feature-mask configuration on 3.1.x and 4.0.x.
    AdminExtendedConfiguration,
    /// CTAP SM2 configuration read introduced in 3.0.
    AdminSm2,
    /// Legacy nine-byte native-layout CTAP SM2 configuration, 3.0.x only.
    AdminLegacySm2,
    /// Observed PIV applet availability.
    Piv,
    /// Re-selecting PIV clears PIN and management authentication on 2.x and 3.0.x.
    /// The 3.1.x and 4.0.x release series preserve those grants on re-selection.
    PivSelectResetsAuthentication,
    /// PIV metadata command availability.
    Metadata,
    /// NIST P-256 capability/algorithm (wire support remains context-dependent).
    EccP256,
    /// NIST P-384 capability/algorithm (wire support remains context-dependent).
    EccP384,
    /// Configurable PIV algorithm extensions.
    AlgorithmExtensions,
    /// Retired key-management slot range.
    RetiredSlots,
    /// Object PUT DATA, including certificate containers.
    ObjectWrites,
    /// Short command chaining for PUT DATA.
    ObjectWriteChaining,
    /// Compact PIV key/certificate directory.
    MetadataDirectory,
    /// Per-slot UTF-16LE container names.
    ContainerNames,
    /// Move/delete ordinary asymmetric keys without moving certificates.
    KeyMoveDelete,
    /// Retry configuration that resets both PIN and PUK to defaults.
    RetryReset,
    /// Replacement of the complete algorithm configuration.
    AlgorithmConfigWrite,
    /// PIV INS EE algorithm-extension reads require management authorization
    /// on 3.0.x. The 3.1.x and 4.0.x series require it only for writes.
    PivProtectedAlgorithmConfigRead,
    /// SM2 key agreement with separate peer static and ephemeral points.
    Sm2Agreement,
    /// On-device PIV attestation certificate generation.
    Attestation,
    /// Explicit reset after both PIN and PUK are blocked.
    PivReset,
    /// Certificate removal using an empty 53 container.
    CertificateDeletion,
}
/// Admin READ CONFIG layout selected from actual firmware, never response length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminConfigurationLayout {
    /// 1.3: seven bytes, ending with OpenPGP SIG/DEC/AUT touch flags and cache time.
    TouchPolicies,
    /// 1.5.2–1.6.1: five bytes including keyboard, NDEF and WebUSB flags.
    Basic,
    /// 1.6.2–2.x: six bytes; the final byte controls keyboard return.
    KeyboardReturn,
    /// 3.0.x: six bytes; bytes 1 and 5 are reserved.
    Reserved,
    /// 3.1: six bytes; byte 5 is the applet feature mask.
    Features,
}
/// Management-key block algorithm, separate from asymmetric key algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagementKeyAlgorithm {
    /// Three-key triple DES, 24-byte key and eight-byte authentication block.
    Tdes,
    /// AES-192, 24-byte key and sixteen-byte authentication block.
    Aes192,
}
impl ManagementKeyAlgorithm {
    /// PIV GENERAL AUTHENTICATE / SET MANAGEMENT KEY algorithm identifier.
    pub fn wire_id(self) -> u8 {
        match self {
            Self::Tdes => 0x03,
            Self::Aes192 => 0x0a,
        }
    }
    /// Required witness and challenge length in bytes.
    pub fn block_len(self) -> usize {
        match self {
            Self::Tdes => 8,
            Self::Aes192 => 16,
        }
    }
}
/// Semantic algorithm names, independent of configurable wire identifiers.
/// An enum variant does not promise a factory implementation or firmware support.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Algorithm {
    /// RSA with a 1024-bit modulus.
    Rsa1024,
    /// RSA with a 2048-bit modulus.
    Rsa2048,
    /// RSA with a 3072-bit modulus.
    Rsa3072,
    /// RSA with a 4096-bit modulus.
    Rsa4096,
    /// NIST P-256 capability/algorithm (wire support remains context-dependent).
    EccP256,
    /// NIST P-384 capability/algorithm (wire support remains context-dependent).
    EccP384,
    /// NIST P-521.
    EccP521,
    /// SEC secp256k1.
    Secp256k1,
    /// SM2 elliptic-curve algorithm.
    Sm2,
    /// Ed25519 signature algorithm.
    Ed25519,
    /// X25519 key agreement.
    X25519,
    /// ML-DSA-65 signature algorithm.
    MlDsa65,
    /// ML-KEM-768 key encapsulation.
    MlKem768,
    /// ML-DSA-44 signature algorithm.
    MlDsa44,
    /// ML-KEM-512 key encapsulation.
    MlKem512,
    /// ML-DSA-87 signature algorithm.
    MlDsa87,
    /// ML-KEM-1024 key encapsulation.
    MlKem1024,
    /// Ed448 signature algorithm.
    Ed448,
    /// X448 key agreement.
    X448,
}
impl Algorithm {
    fn introduced_in_4_0(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa87
                | Self::MlKem512
                | Self::MlKem1024
                | Self::Ed448
                | Self::X448
        )
    }
}
// EE configuration order after the enable byte. The seven-byte layout
// omits P-521, and only a complete 4.0 map defines the last six fields.
const PIV_EXTENSIONS: [Algorithm; 15] = [
    Algorithm::Ed25519,
    Algorithm::Rsa3072,
    Algorithm::Rsa4096,
    Algorithm::X25519,
    Algorithm::Secp256k1,
    Algorithm::EccP521,
    Algorithm::Sm2,
    Algorithm::MlDsa65,
    Algorithm::MlKem768,
    Algorithm::MlDsa44,
    Algorithm::MlKem512,
    Algorithm::Ed448,
    Algorithm::X448,
    Algorithm::MlDsa87,
    Algorithm::MlKem1024,
];
const PIV_3_1_ID_COUNT: usize = 9;
const PIV_EXTENDED_MAP_LEN: usize = 1 + PIV_EXTENSIONS.len();

/// Owned observed extension-ID mapping, preserving the original bytes.
/// Missing extension fields stay absent; a disabled mapping exposes no command IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmConfig {
    raw: Vec<u8>,
    // Number of validated IDs following the enable flag. Unknown suffixes
    // and malformed disabled maps remain available only through raw().
    id_count: usize,
}
impl AlgorithmConfig {
    /// Parse observed configuration without inventing missing extension fields.
    ///
    /// Seven bytes use the legacy layout. The ten-byte map adds P-521,
    /// ML-DSA-65 and ML-KEM-768. The sixteen-byte map appends ML-DSA-44,
    /// ML-KEM-512, Ed448, X448, ML-DSA-87 and ML-KEM-1024.
    /// Disabled maps retain their raw bytes. Only [`DeviceProfile::algorithm_from_wire_id`]
    /// can use a valid disabled map to identify existing keys on 4.0.x.
    /// Bytes beyond the understood fields are preserved by [`Self::raw`].
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidResponse`] for fewer than seven bytes, an invalid
    /// enable flag, or zero/reserved/duplicate IDs among enabled, recognized fields.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        if data.len() < 7 || data[0] > 1 {
            return Err(Error::new(ErrorKind::InvalidResponse));
        }
        let extended = data.len() >= PIV_EXTENDED_MAP_LEN;
        let ids = if extended {
            &data[1..PIV_EXTENDED_MAP_LEN]
        } else {
            &data[1..data.len().min(1 + PIV_3_1_ID_COUNT)]
        };
        let valid = ids.iter().enumerate().all(|(i, &id)| {
            let reserved = if extended {
                matches!(id, 0x03 | 0x0a | 0xff)
            } else {
                id == 0x06
            };
            !reserved && !matches!(id, 0 | 0x07 | 0x11 | 0x14) && !ids[..i].contains(&id)
        });
        if !valid && data[0] == 1 {
            return Err(Error::new(ErrorKind::InvalidResponse));
        }
        Ok(Self {
            raw: data.to_vec(),
            id_count: if valid { ids.len() } else { 0 },
        })
    }
    /// Return whether the observed configuration enables algorithm extensions.
    pub fn enabled(&self) -> bool {
        self.raw[0] == 1
    }
    /// Return an observed ID only when extensions are enabled and the field exists.
    pub fn wire_id(&self, algorithm: Algorithm) -> Option<u8> {
        if !self.enabled() {
            return None;
        }
        PIV_EXTENSIONS
            .into_iter()
            .filter(|a| self.raw.len() != 7 || *a != Algorithm::EccP521)
            .zip(&self.raw[1..=self.id_count])
            .find_map(|(a, &id)| (a == algorithm).then_some(id))
    }
    // Identification and EE writes require a valid map regardless of the switch.
    fn complete_4_0_map(&self) -> Option<&[u8]> {
        (self.raw.len() == PIV_EXTENDED_MAP_LEN && self.id_count == PIV_EXTENSIONS.len())
            .then_some(&self.raw[1..])
    }
    /// Borrow the complete original configuration, including unrecognized trailing bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
}
/// Immutable identity observations; contains neither credentials nor a connection.
#[derive(Clone, Debug)]
pub struct DeviceInfo {
    firmware_text: Vec<u8>,
    firmware: Option<FirmwareVersion>,
    model: Option<String>,
    serial: Option<Vec<u8>>,
    piv_version: Option<PivApplicationVersion>,
}
impl DeviceInfo {
    /// Borrow original actual-firmware bytes; they need not be valid UTF-8.
    pub fn firmware_text(&self) -> &[u8] {
        &self.firmware_text
    }
    /// Borrow a parsed firmware version, or None if the original form was unrecognized.
    pub fn firmware(&self) -> Option<&FirmwareVersion> {
        self.firmware.as_ref()
    }
    /// Borrow the optional model text from Admin discovery.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }
    /// Borrow the optional four serial bytes; not a connection-generation identifier.
    pub fn serial(&self) -> Option<&[u8]> {
        self.serial.as_deref()
    }
    /// Return the independently observed PIV application version.
    pub fn piv_version(&self) -> Option<PivApplicationVersion> {
        self.piv_version
    }
}
/// Observations supplied together by a probe of one device. No credentials or I/O handles.
#[derive(Clone, Debug)]
pub struct DeviceObservations {
    /// Required nonempty actual-firmware bytes (at most 256).
    pub firmware_text: Vec<u8>,
    /// Optional Admin model text.
    pub model: Option<String>,
    /// Optional four-byte Admin serial observation.
    pub serial: Option<Vec<u8>>,
    /// Optional PIV application version; its presence establishes PIV observation.
    pub piv_version: Option<PivApplicationVersion>,
    /// Optional validated algorithm extension configuration.
    pub algorithm_config: Option<AlgorithmConfig>,
    /// Discovery outcomes to retain when normalizing the snapshot.
    pub warnings: Vec<CompatibilityWarning>,
}
impl DeviceObservations {
    /// Own firmware bytes with other observations absent. Validation is deferred to
    /// [`DeviceProfile::from_observations`]; the caller must supply one device's data.
    pub fn new(firmware_text: Vec<u8>) -> Self {
        Self {
            firmware_text,
            model: None,
            serial: None,
            piv_version: None,
            algorithm_config: None,
            warnings: Vec::new(),
        }
    }
}
/// Nonfatal compatibility/discovery information retained in a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatibilityWarning {
    /// Firmware text could not be parsed; raw bytes remain available.
    UnrecognizedFirmware,
    /// Firmware is outside the known compatibility series/ranges; conservative fallback applies.
    LatestKnownFallback,
    /// A development/build suffix is retained; compatibility uses its numeric base version.
    DeclaredBaseVersion,
    /// The named optional probe command reported an unsupported status.
    OptionalCommandUnsupported(&'static str),
    /// The named optional probe command requires authentication; no default was tried.
    OptionalCommandNeedsAuthentication(&'static str),
}
/// Caller-owned immutable capability snapshot for one connection generation.
///
/// Contains no live connection, login state, or credentials. Applet constructors
/// copy the configuration they require, so this value may then be dropped.
/// Reprobe after connection replacement or protocol-affecting configuration changes.
#[derive(Clone, Debug)]
pub struct DeviceProfile {
    device: device::Device,
    info: DeviceInfo,
    config: Option<AlgorithmConfig>,
    legacy_piv_extensions: Option<bool>,
    warnings: Vec<CompatibilityWarning>,
}
impl DeviceProfile {
    /// Normalize owned observations without contacting a device.
    ///
    /// Development/build suffixes retain their identity but use the declared
    /// numeric version's compatibility rules. Patch releases in 3.1.x and 4.0.x
    /// share their series rules; historical patch boundaries remain unchanged.
    /// Unknown series remain usable under conservative capability decisions;
    /// this does not attest that supplied observations came from the same device.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidResponse`] for empty/oversized firmware bytes or
    /// a present serial whose length is not four bytes.
    ///
    /// # Examples
    /// ```
    /// use canokey_compat::{Capability, DeviceObservations, DeviceProfile,
    ///     PivApplicationVersion, Support};
    /// let mut observed = DeviceObservations::new(b"9.0.0".to_vec());
    /// observed.piv_version = Some(PivApplicationVersion([5, 7, 0]));
    /// let profile = DeviceProfile::from_observations(observed)?;
    /// assert_eq!(profile.capability(Capability::Piv).support, Support::Supported);
    /// assert_eq!(profile.capability(Capability::Metadata).support, Support::Unknown);
    /// # Ok::<(), canokey_protocol::Error>(())
    /// ```
    pub fn from_observations(mut observations: DeviceObservations) -> Result<Self, Error> {
        if observations.firmware_text.is_empty()
            || observations.firmware_text.len() > 256
            || observations.serial.as_ref().is_some_and(|s| s.len() != 4)
        {
            return Err(Error::new(ErrorKind::InvalidResponse));
        }
        let firmware = std::str::from_utf8(&observations.firmware_text)
            .ok()
            .and_then(FirmwareVersion::parse);
        if firmware.is_none() {
            observations
                .warnings
                .push(CompatibilityWarning::UnrecognizedFirmware);
        } else if firmware
            .as_ref()
            .is_some_and(|f| f.compatibility_base() > (3, 1, 0))
        {
            observations
                .warnings
                .push(CompatibilityWarning::LatestKnownFallback);
        } else if firmware.as_ref().is_some_and(|f| f.suffix.is_some()) {
            observations
                .warnings
                .push(CompatibilityWarning::DeclaredBaseVersion);
        }
        Ok(Self {
            device: device::Device::new(observations.model.as_deref()),
            info: DeviceInfo {
                firmware_text: observations.firmware_text,
                firmware,
                model: observations.model,
                serial: observations.serial,
                piv_version: observations.piv_version,
            },
            config: observations.algorithm_config,
            legacy_piv_extensions: None,
            warnings: observations.warnings,
        })
    }
    /// Borrow immutable raw and normalized device information.
    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }
    /// Borrow retained discovery outcomes and normalization warnings.
    pub fn warnings(&self) -> &[CompatibilityWarning] {
        &self.warnings
    }
    /// Borrow observed algorithm configuration, if discovery supplied it.
    pub fn algorithm_config(&self) -> Option<&AlgorithmConfig> {
        self.config.as_ref()
    }
    /// Return a new snapshot with a caller-confirmed 2.x Admin PIV-extension flag.
    /// READ CONFIG does not expose this flag. Supply it only from an explicit,
    /// acknowledged Admin 40/07 write on this connection generation, never a lost
    /// response or a guessed default. No credentials or global state are retained.
    /// Rejects non-2.x/unknown firmware and conflicting observed EE configuration.
    pub fn with_legacy_piv_extensions(&self, enabled: bool) -> Result<Self, Error> {
        self.capability(Capability::AdminLegacyPivExtensions)
            .require()?;
        if self.config.is_some() {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let mut profile = self.clone();
        profile.legacy_piv_extensions = Some(enabled);
        Ok(profile)
    }
    /// Caller-confirmed 2.x extension enablement, absent when not established.
    pub fn legacy_piv_extensions(&self) -> Option<bool> {
        self.legacy_piv_extensions
    }
    /// Resolve a feature using observations, recognized firmware, or conservative fallback.
    /// Never probes the card or changes this snapshot.
    pub fn capability(&self, feature: Capability) -> CapabilityStatus {
        use {Evidence::*, Support::*};
        if let Some(status) = self.device_status(feature) {
            return status;
        }
        match feature {
            Capability::AdminLed
            | Capability::AdminNdefReadOnly
            | Capability::AdminFactoryReset
            | Capability::AdminOpenPgpReset
            | Capability::AdminPivReset
            | Capability::AdminOathReset
            | Capability::AdminNdefReset
            | Capability::TouchPolicy
            | Capability::OathSetDefault
            | Capability::WebAuthn
            | Capability::Ndef => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::PivReset => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::PivSelectResetsAuthentication => {
                return self.firmware_range((2, 0, 0), (3, 0, 3))
            }
            Capability::ObjectWrites => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::ObjectWriteChaining => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::Oath => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::OathLegacy => return self.firmware_range((1, 3, 0), (1, 3, 0)),
            Capability::OathModern => return self.firmware_range((1, 5, 2), (3, 1, 0)),
            Capability::OathFullResponse | Capability::OathRenameCollisionCheck => {
                return self.firmware_range((2, 0, 0), (3, 1, 0))
            }
            Capability::OathReliablePagination => return self.firmware_range((3, 0, 1), (3, 1, 0)),
            Capability::OathSetDefaultSlots => return self.firmware_range((3, 0, 0), (3, 1, 0)),
            Capability::OathSerial
            | Capability::AdminKeymap
            | Capability::OathChallengeResponse => {
                return self.firmware_range((3, 1, 0), (3, 1, 0))
            }
            Capability::OpenPgp => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::OpenPgpWrappedData => return self.firmware_range((2, 0, 0), (3, 1, 0)),
            Capability::OpenPgpAlgorithmInformation | Capability::OpenPgpPublicKeyLengthFix => {
                return self.firmware_range((1, 6, 1), (3, 1, 0))
            }
            Capability::OpenPgpUif | Capability::OpenPgpBareAgreement => {
                return self.firmware_range((1, 5, 2), (3, 1, 0))
            }
            Capability::OpenPgpRetryReset
            | Capability::OpenPgpWrappedAlgorithmInformation
            | Capability::OpenPgpShortDigest => return self.firmware_range((3, 1, 0), (3, 1, 0)),
            Capability::Admin => return self.firmware_range((1, 3, 0), (3, 1, 0)),
            Capability::AdminNdef | Capability::AdminWebUsb | Capability::AdminNdefWebUsb => {
                return self.firmware_range((1, 5, 2), (3, 1, 0))
            }
            Capability::AdminKeyboard => return self.firmware_range((1, 3, 0), (2, 0, 1)),
            Capability::AdminKeyboardReturn => return self.firmware_range((1, 6, 2), (2, 0, 1)),
            Capability::AdminLegacyPivExtensions => {
                return self.firmware_range((2, 0, 0), (2, 0, 1))
            }
            Capability::AdminLegacyOpenPgpTouch => {
                return self.firmware_range((1, 3, 0), (1, 3, 0))
            }
            Capability::AdminCtapReset
            | Capability::AdminPassReset
            | Capability::AdminCtapPassReset
            | Capability::AdminNfc
            | Capability::AdminSm2
            | Capability::AdminPassConfig => return self.firmware_range((3, 0, 0), (3, 1, 0)),
            Capability::AdminPublicNfcStatus => return self.firmware_range((3, 0, 1), (3, 1, 0)),
            Capability::AdminLegacySm2 => return self.firmware_range((3, 0, 0), (3, 0, 3)),
            Capability::PivProtectedAlgorithmConfigRead => {
                return self.firmware_range((3, 0, 0), (3, 0, 3))
            }
            Capability::AdminPublicConfiguration | Capability::AdminExtendedConfiguration => {
                return self.firmware_range((3, 1, 0), (3, 1, 0))
            }
            Capability::CertificateDeletion
            | Capability::MetadataDirectory
            | Capability::ContainerNames
            | Capability::KeyMoveDelete
            | Capability::RetryReset
            | Capability::AlgorithmConfigWrite
            | Capability::Sm2Agreement
            | Capability::Attestation => return self.firmware_range((3, 1, 0), (3, 1, 0)),
            _ => {}
        }
        if feature == Capability::Piv {
            return CapabilityStatus {
                support: if self.info.piv_version.is_some() {
                    Supported
                } else {
                    Unknown
                },
                evidence: Observed,
            };
        }
        if feature == Capability::AlgorithmExtensions {
            if let Some(enabled) = self.legacy_piv_extensions {
                return CapabilityStatus {
                    support: if enabled { Supported } else { Unsupported },
                    evidence: Observed,
                };
            }
            if self
                .warnings
                .contains(&CompatibilityWarning::OptionalCommandUnsupported(
                    "algorithm_config",
                ))
            {
                return CapabilityStatus {
                    support: Unsupported,
                    evidence: Observed,
                };
            }
            if self
                .warnings
                .contains(&CompatibilityWarning::OptionalCommandNeedsAuthentication(
                    "algorithm_config",
                ))
            {
                return CapabilityStatus {
                    support: Unknown,
                    evidence: Observed,
                };
            }
            if let Some(config) = &self.config {
                return CapabilityStatus {
                    support: if config.enabled() {
                        Supported
                    } else {
                        Unsupported
                    },
                    evidence: Observed,
                };
            }
        }
        let threshold = match feature {
            Capability::EccP256 | Capability::EccP384 => (1, 3, 0),
            _ => (2, 0, 0),
        };
        if let Some(version) = self.info.firmware.as_ref() {
            if ((1, 3, 0)..=(3, 1, 0)).contains(&version.compatibility_base()) {
                return CapabilityStatus {
                    support: if version.compatibility_base() >= threshold {
                        Supported
                    } else {
                        Unsupported
                    },
                    evidence: FirmwareMatrix,
                };
            }
        }
        CapabilityStatus {
            support: if feature == Capability::EccP256 && self.info.piv_version.is_some() {
                Supported
            } else {
                Unknown
            },
            evidence: LatestKnownFallback,
        }
    }
    /// Resolve management-key algorithm support for both External and Mutual modes.
    /// Firmware 1.3..=3.0.3 uses 3DES; 3.1.x/4.0.x use AES-192. Unrecognized
    /// and unknown series remain Unknown. Development builds use their declared
    /// numeric base version; no algorithm is tried implicitly.
    pub fn management_key_support(&self, algorithm: ManagementKeyAlgorithm) -> CapabilityStatus {
        match algorithm {
            ManagementKeyAlgorithm::Tdes => self.firmware_range((1, 3, 0), (3, 0, 3)),
            ManagementKeyAlgorithm::Aes192 => self.firmware_range((3, 1, 0), (3, 1, 0)),
        }
    }
    fn firmware_range(&self, first: (u16, u16, u16), last: (u16, u16, u16)) -> CapabilityStatus {
        if let Some(version) = &self.info.firmware {
            let v = version.compatibility_base();
            if v == (1, 3, 0) || ((1, 5, 2)..=(3, 0, 3)).contains(&v) || v == (3, 1, 0) {
                return CapabilityStatus {
                    support: if (first..=last).contains(&v) {
                        Support::Supported
                    } else {
                        Support::Unsupported
                    },
                    evidence: Evidence::FirmwareMatrix,
                };
            }
        }
        CapabilityStatus {
            support: Support::Unknown,
            evidence: Evidence::LatestKnownFallback,
        }
    }
    /// Whether audited historical firmware needs explicit Le on final short APDUs.
    /// This is a format selector, not authorization: require the applet/feature first.
    pub fn legacy_explicit_le(&self) -> bool {
        self.firmware_range((1, 3, 0), (3, 0, 3)).support == Support::Supported
    }
    /// OpenPGP algorithm availability, independent of PIV IDs/configuration.
    /// Generation is narrower than import/use: pre-2.0 RSA generation accepts
    /// only 2048 bits even when FA advertises 4096. Slot and input checks still apply.
    pub fn openpgp_algorithm_support(
        &self,
        algorithm: Algorithm,
        generate: bool,
    ) -> CapabilityStatus {
        let first = match algorithm {
            Algorithm::Ed448 | Algorithm::X448 => return self.firmware_4_0_support(),
            Algorithm::Rsa2048
            | Algorithm::EccP256
            | Algorithm::EccP384
            | Algorithm::Secp256k1
            | Algorithm::Ed25519
            | Algorithm::X25519 => (1, 3, 0),
            Algorithm::Rsa4096 if !generate => (1, 3, 0),
            Algorithm::Rsa3072 | Algorithm::Rsa4096 => (2, 0, 0),
            Algorithm::EccP521 => (3, 1, 0),
            _ => {
                return CapabilityStatus {
                    support: Support::Unsupported,
                    evidence: Evidence::FirmwareMatrix,
                }
            }
        };
        self.firmware_range(first, (3, 1, 0))
    }
    /// Select READ CONFIG framing from compatibility rules, failing when unknown.
    pub fn admin_configuration_layout(&self) -> Result<AdminConfigurationLayout, Error> {
        self.capability(Capability::Admin).require()?;
        let v = self
            .info
            .firmware
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::CapabilityUnknown))?
            .compatibility_base();
        Ok(if v == (1, 3, 0) {
            AdminConfigurationLayout::TouchPolicies
        } else if v < (1, 6, 2) {
            AdminConfigurationLayout::Basic
        } else if v < (3, 0, 0) {
            AdminConfigurationLayout::KeyboardReturn
        } else if v < (3, 1, 0) {
            AdminConfigurationLayout::Reserved
        } else {
            AdminConfigurationLayout::Features
        })
    }
    fn is_4_0_series(&self) -> bool {
        self.info
            .firmware
            .as_ref()
            .is_some_and(|f| (f.major, f.minor) == (4, 0))
    }
    fn firmware_4_0_support(&self) -> CapabilityStatus {
        let mut status = self.firmware_range((3, 1, 0), (3, 1, 0));
        if status.support == Support::Supported && !self.is_4_0_series() {
            status.support = Support::Unsupported;
        }
        status
    }
    /// Validate supplied CTAP SM2 identifiers for the eight-byte Admin format.
    /// Omitted fields are unchecked until the caller merges the stored values.
    ///
    /// # Errors
    /// Returns a capability error outside the supported series or
    /// [`ErrorKind::InvalidArgument`] for a reserved curve or fixed COSE algorithm.
    pub fn validate_ctap_sm2_ids(
        &self,
        curve_id: Option<i32>,
        algorithm_id: Option<i32>,
    ) -> Result<(), Error> {
        self.capability(Capability::AdminSm2).require()?;
        self.capability(Capability::AdminExtendedConfiguration)
            .require()?;
        if matches!(curve_id, Some(0..=8 | 256..=259))
            || matches!(algorithm_id, Some(-7 | -8 | -49))
            || (self.is_4_0_series()
                && matches!(algorithm_id, Some(-9 | -19 | -35 | -48 | -50 | -51 | -53)))
        {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        Ok(())
    }
    /// Check a PIV PIN before submission. Firmware 4.0.x requires six to eight
    /// ASCII digits with optional trailing FF padding. Older firmware accepts
    /// the byte-oriented legacy form. PUKs are separate binary fields.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidPin`] for an invalid length or encoding.
    pub fn validate_piv_pin(&self, pin: &[u8]) -> Result<(), Error> {
        if !(1..=8).contains(&pin.len()) {
            return Err(Error::new(ErrorKind::InvalidPin));
        }
        if self.is_4_0_series() {
            let digits = pin.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits < 6 || pin[digits..].iter().any(|&b| b != 0xff) {
                return Err(Error::new(ErrorKind::InvalidPin));
            }
        }
        Ok(())
    }

    /// Check retry counts before resetting PIV credentials to defaults.
    /// The PIN limit is 10 on 4.0.x and 15 on 3.1.x. PUK limits reach 15.
    ///
    /// # Errors
    /// Returns a capability error for unconfirmed retry reset support or
    /// [`ErrorKind::InvalidArgument`] for zero or excessive counts.
    pub fn validate_piv_retry_limits(&self, pin: u8, puk: u8) -> Result<(), Error> {
        self.capability(Capability::RetryReset).require()?;
        let max_pin = if self.is_4_0_series() { 10 } else { 15 };
        if !(1..=max_pin).contains(&pin) || !(1..=15).contains(&puk) {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        Ok(())
    }

    /// Return the required F9 provisioning algorithm from actual firmware.
    /// This does not infer an installed signer or certificate.
    ///
    /// # Errors
    /// Returns a capability error without evidenced attestation support.
    pub fn piv_attestation_algorithm(&self) -> Result<Algorithm, Error> {
        self.capability(Capability::Attestation).require()?;
        Ok(if self.is_4_0_series() {
            Algorithm::EccP384
        } else {
            Algorithm::EccP256
        })
    }

    /// Support for PIV Always and Cached policies, including management keys.
    /// On 4.0.x, NFC-only devices use a bounded power-on window for presence.
    pub fn piv_touch_policy_support(&self) -> CapabilityStatus {
        if self.is_4_0_series() && self.kind() == DeviceKind::Air {
            self.capability(Capability::NfcPowerOnPresence)
        } else {
            self.capability(Capability::TouchPolicy)
        }
    }

    /// Maximum classic EdDSA message size in bytes, excluding the GA template.
    /// Algorithm availability is checked separately.
    pub fn piv_classic_eddsa_limit(&self) -> usize {
        if self.is_4_0_series() {
            544
        } else {
            512
        }
    }

    /// Whether PIV uses the 4.0.x PQC APDU field tags and ML-DSA input modes.
    /// This selects wire encoding. Callers still check algorithm support separately.
    pub fn piv_uses_new_pqc_tags(&self) -> bool {
        self.is_4_0_series()
    }
    fn extension_wire_id(&self, algorithm: Algorithm) -> Option<u8> {
        let config = self.config.as_ref()?;
        if self.is_4_0_series() {
            config.complete_4_0_map()?;
            return config.wire_id(algorithm);
        }
        if algorithm.introduced_in_4_0() {
            return None;
        }
        let id = config.wire_id(algorithm)?;
        // 3.1 introduces AES management (0A) and randomized Ed25519 (FF).
        // Preserve the observation, but never use a colliding ID for another mode.
        if id == 0x06
            || (self
                .info
                .firmware
                .as_ref()
                .is_some_and(|f| f.compatibility_base() >= (3, 1, 0))
                && [0x0a, 0xff].contains(&id))
        {
            return None;
        }
        Some(id)
    }
    /// Resolve a PIV wire identifier without authorizing key use. On 3.1 and newer,
    /// reserved AES-management/randomized-signing IDs never resolve as extensions,
    /// even if malformed configuration observations assign them. Raw bytes remain
    /// available through algorithm_config; older layouts retain their own IDs.
    /// On 4.0.x, configurable command IDs require an enabled 16-byte map.
    /// ID 03 is reserved and 06 can be assigned to an extension. To identify
    /// stored keys, use [`Self::algorithm_from_wire_id`].
    pub fn algorithm_wire_id(&self, algorithm: Algorithm) -> Option<u8> {
        match algorithm {
            Algorithm::Rsa1024 => (!self.is_4_0_series()).then_some(0x06),
            Algorithm::Rsa2048 => Some(0x07),
            Algorithm::EccP256 => Some(0x11),
            Algorithm::EccP384 => Some(0x14),
            _ => {
                if self.config.is_some() || self.is_4_0_series() {
                    return self.extension_wire_id(algorithm);
                }
                let legacy = self.info.firmware.as_ref().is_some_and(|f| {
                    f.compatibility_base() >= (2, 0, 0) && f.compatibility_base() < (3, 0, 0)
                });
                match algorithm {
                    Algorithm::Ed25519 => Some(if legacy { 0x22 } else { 0xe0 }),
                    Algorithm::Rsa3072 => Some(if legacy { 0x50 } else { 0x05 }),
                    Algorithm::Rsa4096 => Some(if legacy { 0x51 } else { 0x16 }),
                    Algorithm::X25519 => Some(if legacy { 0x52 } else { 0xe1 }),
                    Algorithm::Secp256k1 if legacy => Some(0x53),
                    Algorithm::Sm2 if legacy => Some(0x54),
                    _ => None,
                }
            }
        }
    }
    /// Resolve an observed asymmetric algorithm byte without authorizing key use.
    /// On 4.0.x a complete, valid map identifies existing keys even when disabled.
    /// Unknown IDs remain absent. Use [`Self::key_algorithm_support`] for operations.
    pub fn algorithm_from_wire_id(&self, id: u8) -> Option<Algorithm> {
        match id {
            0x07 => return Some(Algorithm::Rsa2048),
            0x11 => return Some(Algorithm::EccP256),
            0x14 => return Some(Algorithm::EccP384),
            0x06 if !self.is_4_0_series() => return Some(Algorithm::Rsa1024),
            _ => {}
        }
        if self.is_4_0_series() {
            // Firmware reports the configured ID for stored keys independently
            // of the switch used to dispatch commands. Never guess default IDs.
            return self
                .config
                .as_ref()?
                .complete_4_0_map()?
                .iter()
                .position(|&wire| wire == id)
                .map(|i| PIV_EXTENSIONS[i]);
        }
        PIV_EXTENSIONS
            .into_iter()
            .find(|a| self.algorithm_wire_id(*a) == Some(id))
    }
    /// Whether a slot reference is implemented in the inspected firmware range.
    /// Primary slots are available from 1.3; 82/83 from 2.0; 84..95 from 3.1.
    /// Management/PIN references are not asymmetric slots.
    pub fn piv_slot_support(&self, reference: u8) -> CapabilityStatus {
        match reference {
            0x9a | 0x9c | 0x9d | 0x9e => self.firmware_range((1, 3, 0), (3, 1, 0)),
            0x82 | 0x83 => self.firmware_range((2, 0, 0), (3, 1, 0)),
            0x84..=0x95 => self.firmware_range((3, 1, 0), (3, 1, 0)),
            _ => CapabilityStatus {
                support: Support::Unsupported,
                evidence: Evidence::FirmwareMatrix,
            },
        }
    }
    /// Whether the configuration read is known, independently of extension enablement
    /// and authentication requirements. Disabled extensions do not disable this read.
    pub fn algorithm_config_read_support(&self) -> CapabilityStatus {
        if self
            .warnings
            .contains(&CompatibilityWarning::OptionalCommandUnsupported(
                "algorithm_config",
            ))
        {
            return CapabilityStatus {
                support: Support::Unsupported,
                evidence: Evidence::Observed,
            };
        }
        self.firmware_range((3, 0, 0), (3, 1, 0))
    }
    /// Validate a complete PIV algorithm configuration for writing to this firmware.
    /// The 3.1.x series uses ten bytes. The 4.0.x series uses sixteen and validates
    /// IDs even when extensions are disabled.
    ///
    /// # Errors
    /// Returns a capability error for unsupported or unknown firmware, or
    /// InvalidArgument for a map with the wrong length or invalid IDs.
    pub fn validate_algorithm_config_write(&self, config: &AlgorithmConfig) -> Result<(), Error> {
        self.capability(Capability::AlgorithmConfigWrite)
            .require()?;
        let ids = &config.raw()[1..];
        let valid = if self.is_4_0_series() {
            config.complete_4_0_map().is_some()
        } else {
            // Parsing already checked enabled legacy IDs for duplicates and
            // collisions. 3.1 also reserves AES management and randomized EdDSA.
            ids.len() == PIV_3_1_ID_COUNT
                && (!config.enabled() || !ids.iter().any(|id| matches!(id, 0x0a | 0xff)))
        };
        if !valid {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        Ok(())
    }
    /// Whether the evidenced PIV framing requires short APDUs even when the
    /// transport accepts extended commands. Firmware 4.0.x requires short framing.
    pub fn piv_requires_short_apdus(&self) -> bool {
        self.is_4_0_series()
    }
    /// Return whether the recognized 2.0.x and 3.0.x firmware requires a single
    /// GENERAL AUTHENTICATE command APDU. These versions allow short command
    /// chaining for PUT DATA only. Response continuations are independent.
    pub fn piv_general_authenticate_requires_unchained_apdu(&self) -> bool {
        self.capability(Capability::AdminLegacyPivExtensions)
            .support
            == Support::Supported
            || self
                .capability(Capability::PivProtectedAlgorithmConfigRead)
                .support
                == Support::Supported
    }
    /// Whether an asymmetric algorithm is evidenced for PIV key operations.
    /// Extended algorithms require observed enabled IDs or a caller-confirmed 2.x
    /// Admin switch with firmware-fixed IDs; guessed fallback IDs
    /// never authorize a key write. RSA-1024 is not implemented by inspected firmware.
    /// Ed/X operations require the encoding fixes from 3.0.1 onward.
    /// ML-DSA-44/87, ML-KEM-512/1024 and Curve448 require 4.0.x and observed IDs.
    pub fn key_algorithm_support(&self, algorithm: Algorithm) -> CapabilityStatus {
        let baseline = self.firmware_range((1, 3, 0), (3, 1, 0));
        if baseline.support != Support::Supported {
            return baseline;
        }
        match algorithm {
            Algorithm::Rsa2048 | Algorithm::EccP256 | Algorithm::EccP384 => baseline,
            Algorithm::Rsa1024 => CapabilityStatus {
                support: Support::Unsupported,
                evidence: Evidence::FirmwareMatrix,
            },
            _ => {
                let range = if algorithm.introduced_in_4_0() {
                    self.firmware_4_0_support()
                } else {
                    self.firmware_range(
                        match algorithm {
                            Algorithm::Ed25519 | Algorithm::X25519 => (3, 0, 1),
                            Algorithm::EccP521 | Algorithm::MlDsa65 | Algorithm::MlKem768 => {
                                (3, 1, 0)
                            }
                            _ => (2, 0, 0),
                        },
                        (3, 1, 0),
                    )
                };
                if range.support != Support::Supported {
                    return range;
                }
                CapabilityStatus {
                    support: match &self.config {
                        None if self
                            .capability(Capability::AdminLegacyPivExtensions)
                            .support
                            == Support::Supported =>
                        {
                            match self.legacy_piv_extensions {
                                Some(true) => Support::Supported,
                                Some(false) => Support::Unsupported,
                                None => Support::Unknown,
                            }
                        }
                        Some(config) if !config.enabled() => Support::Unsupported,
                        Some(config)
                            if self.is_4_0_series() && config.complete_4_0_map().is_none() =>
                        {
                            Support::Unknown
                        }
                        Some(_) if self.extension_wire_id(algorithm).is_some() => {
                            Support::Supported
                        }
                        Some(config) if config.wire_id(algorithm).is_some() => Support::Unsupported,
                        _ => Support::Unknown,
                    },
                    evidence: Evidence::Observed,
                }
            }
        }
    }

    /// Resolve algorithm support for classic PIV signing and RSA decryption
    /// with legacy defaults explicitly allowed. Algorithm-specific operation
    /// constraints still apply. With an unobserved configuration, the recognized
    /// 2.0.0/2.0.1 fixed RSA-3072/4096 IDs and 3.0.0–3.0.3 default RSA IDs
    /// permit one attempt. Ed25519 is included on 3.0.1–3.0.3. A firmware-matrix
    /// decision permits a command even when the card's extension state is unknown.
    /// Observed configuration, an explicit legacy switch value and known firmware
    /// restrictions take precedence. Use [`Self::key_algorithm_support`] for writes.
    pub fn piv_sign_decrypt_algorithm_support(&self, algorithm: Algorithm) -> CapabilityStatus {
        let status = self.key_algorithm_support(algorithm);
        if status.support != Support::Unknown || self.config.is_some() {
            return status;
        }
        let legacy_rsa = self
            .capability(Capability::AdminLegacyPivExtensions)
            .support
            == Support::Supported
            && matches!(algorithm, Algorithm::Rsa3072 | Algorithm::Rsa4096);
        let protected_defaults = self
            .capability(Capability::PivProtectedAlgorithmConfigRead)
            .support
            == Support::Supported
            && self.algorithm_config_read_support().support == Support::Supported
            && matches!(
                algorithm,
                Algorithm::Rsa3072 | Algorithm::Rsa4096 | Algorithm::Ed25519
            );
        if legacy_rsa || protected_defaults {
            return CapabilityStatus {
                support: Support::Supported,
                evidence: Evidence::FirmwareMatrix,
            };
        }
        status
    }
    /// Whether the firmware supports the explicit streaming signing protocol.
    /// Accepts ML-DSA, randomized Ed25519/Ed448 and SM2.
    /// Requires 3.1.x/4.0.x and observed enabled algorithm IDs; unknown series remain Unknown.
    pub fn streaming_signing_support(&self, algorithm: Algorithm) -> CapabilityStatus {
        if !matches!(
            algorithm,
            Algorithm::MlDsa44
                | Algorithm::MlDsa65
                | Algorithm::MlDsa87
                | Algorithm::Ed25519
                | Algorithm::Ed448
                | Algorithm::Sm2
        ) {
            return CapabilityStatus {
                support: Support::Unsupported,
                evidence: Evidence::FirmwareMatrix,
            };
        }
        let version = self.firmware_range((3, 1, 0), (3, 1, 0));
        if version.support != Support::Supported {
            return version;
        }
        self.key_algorithm_support(algorithm)
    }
    /// Whether GET METADATA on a known empty key slot may return legacy 6900.
    pub fn legacy_empty_key_metadata(&self) -> bool {
        self.info
            .firmware
            .as_ref()
            .is_some_and(|v| ((2, 0, 0)..(3, 0, 0)).contains(&v.compatibility_base()))
    }
    /// Whether the evidenced SM2 signature response is fixed-width r || s.
    /// The 3.1.x/4.0.x series use this encoding; earlier supported releases use DER.
    /// This encoding selector is not a support check: require key_algorithm_support
    /// first, since unknown firmware series must not inherit a guessed encoding.
    pub fn sm2_uses_p1363_signatures(&self) -> bool {
        self.info
            .firmware
            .as_ref()
            .is_some_and(|v| v.compatibility_base() == (3, 1, 0))
    }
    /// Whether proven legacy firmware returns unwrapped CCC/CHUID objects.
    /// Applet code applies this narrowly to those object types; callers should prefer
    /// the semantic read-object factory over implementing their own workaround.
    pub fn legacy_unwrapped_objects(&self) -> bool {
        self.info
            .firmware
            .as_ref()
            .is_some_and(|f| ((1, 3, 0)..(1, 6, 1)).contains(&f.compatibility_base()))
    }
}
