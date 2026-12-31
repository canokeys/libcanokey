//! Product observations and connection-specific restrictions.
use super::*;
use Support::{Supported, Unknown, Unsupported};

/// Product family identified from Admin model text. These variants are not
/// firmware product IDs. Preserve the original text for future identification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceKind {
    /// Missing, historical or unrecognized model.
    Unknown,
    /// USB development and diagnostic board.
    Dev,
    /// USB product with touch and LED.
    Nano,
    /// Dual-interface product.
    Canary,
    /// NFC-only product.
    Air,
}

impl DeviceKind {
    /// Match a complete Admin model name. Other identity and link observations
    /// never participate in product identification.
    pub fn from_model(model: &str) -> Self {
        let name = model.trim();
        match name.strip_prefix("CanoKey ").unwrap_or(name) {
            "Dev" => Self::Dev,
            "Nano" => Self::Nano,
            "Canary" => Self::Canary,
            "Air" => Self::Air,
            _ => Self::Unknown,
        }
    }

    /// Return hardware limits independent of firmware, link and enabled flags.
    pub fn capabilities(self) -> DeviceCapabilities {
        let (usb, nfc, touch, led) = match self {
            Self::Unknown => (Unknown, Unknown, Unknown, Unknown),
            Self::Dev | Self::Nano => (Supported, Unsupported, Supported, Supported),
            Self::Canary => (Supported, Supported, Supported, Supported),
            Self::Air => (Unsupported, Supported, Unsupported, Unsupported),
        };
        let common = if self == Self::Unknown {
            Unknown
        } else {
            Supported
        };
        DeviceCapabilities {
            usb,
            nfc,
            touch,
            led,
            nfc_switch: match (usb, nfc) {
                (Supported, Supported) => Supported,
                (Unknown, _) => Unknown,
                _ => Unsupported,
            },
            nfc_power_on_presence: nfc,
            ndef: nfc,
            pass: usb,
            keyboard: usb,
            webusb: usb,
            oath: common,
            webauthn: common,
        }
    }
}

/// Hardware ceilings only. Supported means the board can host the feature.
/// Use [`DeviceProfile::capability`] for version and configuration decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceCapabilities {
    /// Direct USB connectivity.
    pub usb: Support,
    /// Contactless connectivity, independent of the current link.
    pub nfc: Support,
    /// Admin control of the global NFC switch.
    pub nfc_switch: Support,
    /// NFC power-on user presence. The card owns expiry and consumption.
    pub nfc_power_on_presence: Support,
    /// NDEF storage.
    pub ndef: Support,
    /// PASS slots.
    pub pass: Support,
    /// USB keyboard output.
    pub keyboard: Support,
    /// WebUSB interface.
    pub webusb: Support,
    /// OATH calculations independent of PASS.
    pub oath: Support,
    /// WebAuthn authenticator.
    pub webauthn: Support,
    /// Physical touch sensor.
    pub touch: Support,
    /// Physical indicator.
    pub led: Support,
}

const PASS: u8 = 1;
const PGP_USB: u8 = 2;
const PGP_NFC: u8 = 4;
const PIV_USB: u8 = 8;
const PIV_NFC: u8 = 16;
const WEBAUTHN: u8 = 32;
const ALL_FEATURES: u8 = 0x3f;

/// One independent Admin configuration switch in byte 5. OpenPGP and PIV
/// each have separate access controls for the two card links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AppletFeature {
    /// PASS keyboard output.
    Pass = PASS,
    /// OpenPGP over direct USB.
    OpenPgpUsb = PGP_USB,
    /// OpenPGP over contactless.
    OpenPgpNfc = PGP_NFC,
    /// PIV over direct USB.
    PivUsb = PIV_USB,
    /// PIV over contactless.
    PivNfc = PIV_NFC,
    /// WebAuthn on all available links.
    WebAuthn = WEBAUTHN,
}

impl DeviceCapabilities {
    /// Hardware ceiling for the six Admin feature bits. Unknown products
    /// retain the historical six-bit range, subject to firmware checks.
    pub fn feature_mask(self) -> u8 {
        let mut mask = ALL_FEATURES;
        if self.usb == Unsupported {
            mask &= !(PGP_USB | PIV_USB);
        }
        if self.nfc == Unsupported {
            mask &= !(PGP_NFC | PIV_NFC);
        }
        if self.pass == Unsupported {
            mask &= !PASS;
        }
        if self.webauthn == Unsupported {
            mask &= !WEBAUTHN;
        }
        mask
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Device {
    pub kind: DeviceKind,
    pub medium: ConnectionMedium,
    available: u8,
    enabled: Option<u8>,
    ndef_enabled: Option<bool>,
}
impl Device {
    pub fn new(model: Option<&str>) -> Self {
        let kind = model.map_or(DeviceKind::Unknown, DeviceKind::from_model);
        Self {
            kind,
            medium: ConnectionMedium::Unknown,
            available: kind.capabilities().feature_mask(),
            enabled: None,
            ndef_enabled: None,
        }
    }

    fn routes(self, usb: u8, nfc: u8) -> u8 {
        match self.medium {
            ConnectionMedium::Usb => usb,
            ConnectionMedium::Nfc => nfc,
            ConnectionMedium::Unknown => usb | nfc,
        }
    }
}

impl DeviceProfile {
    /// Check the current link for CTAP authenticatorReset. On 4.0.x USB
    /// products reset over USB only. NFC-only products reset over NFC.
    /// This does not establish presence or check the card's power-on timer.
    ///
    /// # Errors
    /// Returns a capability error for unavailable WebAuthn, a disallowed
    /// transport or insufficient evidence to choose a reset transport.
    pub fn check_ctap_reset_transport(&self) -> Result<(), Error> {
        self.capability(Capability::WebAuthn).require()?;
        if !self.is_4_0_series() {
            return Ok(());
        }
        match (self.medium(), self.capabilities().usb) {
            (ConnectionMedium::Usb, _) | (ConnectionMedium::Nfc, Unsupported) => Ok(()),
            (ConnectionMedium::Nfc, Supported) => Err(Error::new(ErrorKind::UnsupportedFeature)),
            (ConnectionMedium::Unknown, Supported) if self.capabilities().nfc == Unsupported => {
                Ok(())
            }
            _ => Err(Error::new(ErrorKind::CapabilityUnknown)),
        }
    }

    /// Product family derived from the original Admin observation.
    pub fn kind(&self) -> DeviceKind {
        self.device.kind
    }

    /// Snapshot of the product's hardware limits.
    pub fn capabilities(&self) -> DeviceCapabilities {
        self.kind().capabilities()
    }

    /// Caller-reported card link. Defaults to Unknown even on single-interface boards.
    pub fn medium(&self) -> ConnectionMedium {
        self.device.medium
    }

    /// Copy this snapshot with an explicit link for this connection generation.
    /// Returns UnsupportedFeature for a physically impossible link. Reprobe on
    /// reconnect instead of carrying observations between connections.
    pub fn with_medium(&self, medium: ConnectionMedium) -> Result<Self, Error> {
        let hw = self.capabilities();
        if matches!(medium, ConnectionMedium::Usb) && hw.usb == Unsupported
            || matches!(medium, ConnectionMedium::Nfc) && hw.nfc == Unsupported
        {
            return Err(Error::new(ErrorKind::UnsupportedFeature));
        }
        let mut profile = self.clone();
        profile.device.medium = medium;
        Ok(profile)
    }

    /// Narrow the supported feature bits using a caller-confirmed firmware
    /// build profile, e.g. a partial Dev build. Bits follow Admin byte 5.
    /// Never use current on/off flags as build evidence. Unknown bits return
    /// InvalidArgument. This cannot widen hardware or firmware support.
    pub fn with_available_features(&self, mask: u8) -> Result<Self, Error> {
        if mask & !ALL_FEATURES != 0 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let mut profile = self.clone();
        profile.device.available &= mask;
        Ok(profile)
    }

    /// Copy observed NDEF enablement and byte 5 from a modern Admin READ CONFIG.
    /// Unknown bits have no effect. Rejects firmware without this layout.
    /// Current switch states restrict use, never re-enabling or resetting applets.
    pub fn with_applet_configuration(
        &self,
        ndef_enabled: bool,
        features: u8,
    ) -> Result<Self, Error> {
        self.capability(Capability::AdminExtendedConfiguration)
            .require()?;
        let mut profile = self.clone();
        profile.device.enabled = Some(features);
        profile.device.ndef_enabled = Some(ndef_enabled);
        Ok(profile)
    }

    /// Query a byte 5 switch independently of the current link. Unavailable
    /// routes are Unsupported. Without an observed switch value, the result
    /// is Unknown. This does not establish PIV discovery or authentication.
    pub fn applet_enabled(&self, feature: AppletFeature) -> CapabilityStatus {
        let bit = feature as u8;
        if self.capabilities().feature_mask() & bit == 0 {
            return CapabilityStatus {
                support: Unsupported,
                evidence: Evidence::HardwareMatrix,
            };
        }
        let support = match self.device.enabled {
            _ if self.device.available & bit == 0 => Unsupported,
            Some(flags) if flags & bit != 0 => Supported,
            Some(_) => Unsupported,
            None => Unknown,
        };
        CapabilityStatus {
            support,
            evidence: Evidence::Observed,
        }
    }

    /// Modifiable Admin byte 5 bits after firmware and build restrictions.
    /// Returns UnsupportedFeature or CapabilityUnknown for other layouts.
    pub fn admin_feature_mask(&self) -> Result<u8, Error> {
        self.capability(Capability::AdminExtendedConfiguration)
            .require()?;
        Ok(self.device.available)
    }

    // A restriction overrides even unknown firmware. Missing model evidence
    // preserves the original version rules for existing commands.
    pub(crate) fn device_status(&self, feature: Capability) -> Option<CapabilityStatus> {
        use Capability::*;
        let hw = self.capabilities();
        let d = self.device;
        let hardware = |support| {
            Some(CapabilityStatus {
                support,
                evidence: Evidence::HardwareMatrix,
            })
        };
        let observed = |support| {
            Some(CapabilityStatus {
                support,
                evidence: Evidence::Observed,
            })
        };
        let required = match feature {
            Usb => return hardware(hw.usb),
            Nfc => return hardware(hw.nfc),
            PhysicalTouch => return hardware(hw.touch),
            Led => return hardware(hw.led),
            NfcPowerOnPresence => return hardware(hw.nfc_power_on_presence),
            AdminNfc | AdminPublicNfcStatus => hw.nfc_switch,
            AdminLed => hw.led,
            AdminLegacyOpenPgpTouch | OpenPgpUif | TouchPolicy => hw.touch,
            AdminWebUsb => hw.webusb,
            AdminNdefWebUsb if hw.webusb == Unsupported => Unsupported,
            AdminNdefWebUsb | AdminNdef | AdminNdefReadOnly | AdminNdefReset | Ndef => hw.ndef,
            AdminKeyboard | AdminKeyboardReturn | AdminKeymap | OathSetDefault
            | OathSetDefaultSlots => hw.keyboard,
            AdminFactoryReset => match (self.medium(), hw.usb, hw.nfc) {
                (ConnectionMedium::Nfc, Supported, _) => return observed(Unsupported),
                (ConnectionMedium::Nfc, Unknown, _) => return observed(Unknown),
                (ConnectionMedium::Unknown, _, Supported) => return observed(Unknown),
                (ConnectionMedium::Nfc, Unsupported, Supported) => hw.nfc_power_on_presence,
                _ => hw.touch,
            },
            _ => Supported,
        };
        if required == Unsupported || (required == Unknown && self.kind() != DeviceKind::Unknown) {
            return hardware(required);
        }
        let bits = match feature {
            AdminPassConfig
            | AdminPassReset
            | AdminKeymap
            | OathChallengeResponse
            | OathSetDefault
            | OathSetDefaultSlots => PASS,
            AdminCtapPassReset => PASS | WEBAUTHN,
            AdminCtapReset | AdminSm2 | AdminLegacySm2 | WebAuthn => WEBAUTHN,
            OpenPgp => d.routes(PGP_USB, PGP_NFC),
            Piv => d.routes(PIV_USB, PIV_NFC),
            AdminOpenPgpReset => PGP_USB | PGP_NFC,
            AdminPivReset => PIV_USB | PIV_NFC,
            _ => 0,
        };
        if bits != 0 {
            let available = |mask| {
                if feature == AdminCtapPassReset {
                    mask & bits == bits
                } else {
                    mask & bits != 0
                }
            };
            if !available(hw.feature_mask()) {
                return hardware(Unsupported);
            }
            if !available(d.available) {
                return observed(Unsupported);
            }
            if matches!(
                feature,
                OpenPgp | Piv | WebAuthn | OathSetDefault | OathSetDefaultSlots
            ) {
                let enabled = d.enabled.unwrap_or(ALL_FEATURES) & d.available & bits;
                if enabled == 0 {
                    return observed(Unsupported);
                }
                // A mixed setting on an unspecified dual-interface link
                // cannot authorize an operation on either particular link.
                if enabled != bits & hw.feature_mask() {
                    return observed(Unknown);
                }
            }
        }
        if feature == Ndef && d.ndef_enabled == Some(false) {
            return observed(Unsupported);
        }
        None
    }
}
