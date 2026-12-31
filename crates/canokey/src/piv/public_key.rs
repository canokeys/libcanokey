//! Shared pure public-key encodings, retaining the existing PIV public path.
use super::{Algorithm, DeviceProfile};
pub use crate::key::PublicKey;
pub(super) use crate::key::{curve_len, rsa_len};

pub(super) fn field_tag(profile: &DeviceProfile, algorithm: Algorithm) -> u8 {
    if profile.piv_uses_new_pqc_tags() {
        match algorithm {
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => return 0x87,
            Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024 => return 0x88,
            _ => {}
        }
    }
    0x86
}
