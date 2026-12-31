//! Host-side protocol library for CanoKey devices.
//!
//! Use [`probe_device`] to discover a device, then pass its [`DeviceProfile`]
//! to applet operations. [`admin`], [`ndef`], [`protocol`] and [`compatibility`]
//! are always available. The default features add `piv`, `openpgp`, `oath` and
//! `ctap` (including ClientPIN). Enable only the applets you need when building
//! without default features. C applications use the separate `canokey-c` crate.
//!
//! The library never performs I/O: it builds command APDUs and parses responses,
//! while your application owns the transport and drives every exchange. There is
//! no runtime, no credential cache and no mutable global state. See the quick
//! start below for the driver loop every operation follows.
//!
//! The optional `x509` feature adds owned DER/PEM certificate inspection; `serde`
//! additionally enables serialization of its results. Neither is enabled by default.
//!
//! # Quick start: offline probe
//!
//! The application owns the operation and drives every exchange. This deterministic
//! example checks the emitted commands; replace each fixture lookup with one raw
//! application transport call. Hold the device lock across the entire loop and keep
//! SW1/SW2 in the response. Do not let the transport also process continuation.
//!
//! ```
//! use canokey::{probe_device, ConnectionMedium, DeviceKind, ProbeMode, ProbeOptions, Step};
//! let transcript: &[(&[u8], &[u8])] = &[
//!     (&[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0, 0], &[0x90, 0]),
//!     (&[0, 0x31, 0, 0, 0], b"4.0.0\x90\x00"),
//!     (&[0, 0x31, 1, 0, 0], b"CanoKey Canary\x90\x00"),
//!     (&[0, 0x32, 0, 0, 0], &[1, 2, 3, 4, 0x90, 0]),
//! ];
//! let mut op = probe_device(ProbeOptions {
//!     mode: ProbeMode::Minimal, ..Default::default()
//! })?.with_medium(ConnectionMedium::Nfc)?;
//! let mut step = op.start()?;
//! for &(command, response) in transcript {
//!     assert_eq!(step, Step::Exchange);
//!     assert_eq!(op.command()?.as_bytes(), command);
//!     step = op.advance(response)?;
//! }
//! assert_eq!(step, Step::Done);
//! let profile = op.take_result()?;
//! drop(op); // The profile is independent.
//! assert_eq!(profile.info().firmware_text(), b"4.0.0");
//! assert_eq!(profile.kind(), DeviceKind::Canary);
//! assert_eq!(profile.admin_feature_mask()?, 0x3f);
//! # Ok::<(), canokey::Error>(())
//! ```
//!
//! Use [`ProbeMode::Piv`] (the default) before constructing PIV operations. Minimal
//! probe does not observe the PIV applet and therefore leaves that capability unknown.
//! Transport failures are application errors: drop the operation and drain or isolate
//! pending I/O before releasing the connection. Drop/cancel do not send logout or
//! roll back card effects. See [`Operation`] for the complete lifecycle contract.
//!
#![deny(missing_docs)]
#![forbid(unsafe_code)]
pub mod admin;
pub mod compatibility;
#[cfg(feature = "ctap")]
pub mod ctap;
#[cfg(any(feature = "piv", feature = "openpgp"))]
pub mod key;
pub mod ndef;
#[cfg(feature = "oath")]
pub mod oath;
#[cfg(feature = "openpgp")]
pub mod openpgp;
#[cfg(feature = "piv")]
pub mod piv;
mod probe;
pub mod protocol;

pub use compatibility::{
    AppletFeature, Capability, CapabilityStatus, DeviceCapabilities, DeviceKind, DeviceProfile,
    Evidence, Support,
};
pub use probe::{probe_device, ProbeMode, ProbeOptions};
pub use protocol::{
    apdu, operation, tlv, ConnectionMedium, Error, ErrorKind, ExchangeOptions, Operation,
    OperationLimits, OperationOptions, OperationState, Phase, SecretBytes, SecretReference,
    StatusWord, Step,
};
/// Optional, transport-free X.509 inspection (`x509` feature).
#[cfg(feature = "x509")]
pub use x509_info as x509;
