// SPDX-License-Identifier: Apache-2.0
use canokey::compatibility::{
    Algorithm, AlgorithmConfig, Capability, CompatibilityWarning, DeviceObservations,
    DeviceProfile, Evidence, FirmwareVersion, ManagementKeyAlgorithm, Support,
};

#[test]
fn compatible_patch_releases_keep_identity_and_series_rules() {
    for firmware in [
        "3.1.0",
        "3.1.1",
        "3.1.2",
        "3.1.2+build",
        "3.1.42-dev+g12345678",
        "3.1.65535",
        "4.0.0",
        "4.0.1",
        "4.0.42-dev+g12345678",
        "4.0.65535",
    ] {
        let profile =
            DeviceProfile::from_observations(DeviceObservations::new(firmware.as_bytes().to_vec()))
                .unwrap();
        assert_eq!(profile.info().firmware_text(), firmware.as_bytes());
        let version = FirmwareVersion::parse(firmware).unwrap();
        assert_eq!(profile.info().firmware(), Some(&version));
        assert_eq!(
            profile
                .warnings()
                .contains(&CompatibilityWarning::DeclaredBaseVersion),
            version.suffix.is_some()
        );
        assert!(!profile
            .warnings()
            .contains(&CompatibilityWarning::LatestKnownFallback));
        for feature in [
            Capability::Admin,
            Capability::Metadata,
            Capability::EccP384,
            Capability::AdminPublicConfiguration,
            Capability::OathModern,
            Capability::OathChallengeResponse,
            Capability::OpenPgpRetryReset,
            Capability::KeyMoveDelete,
            Capability::Attestation,
            Capability::CertificateDeletion,
        ] {
            assert_eq!(profile.capability(feature).support, Support::Supported);
            assert_eq!(
                profile.capability(feature).evidence,
                Evidence::FirmwareMatrix
            );
        }
        assert_eq!(
            profile
                .capability(Capability::PivSelectResetsAuthentication)
                .support,
            Support::Unsupported
        );
        assert_eq!(profile.piv_slot_support(0x95).support, Support::Supported);
        assert!(profile.sm2_uses_p1363_signatures());
        assert!(!profile.legacy_explicit_le());
        assert!(profile.admin_configuration_layout().is_ok());
        for status in [
            profile.management_key_support(ManagementKeyAlgorithm::Aes192),
            profile.algorithm_config_read_support(),
            profile.openpgp_algorithm_support(Algorithm::EccP521, true),
        ] {
            assert_eq!(status.support, Support::Supported);
        }
        assert_eq!(
            profile.key_algorithm_support(Algorithm::MlDsa65).support,
            Support::Unknown
        );
    }
}

#[test]
fn unknown_series_remain_restricted() {
    for firmware in ["3.2.0", "3.2.1-dev", "4.1.0", "4.1.42", "5.0.0"] {
        let profile =
            DeviceProfile::from_observations(DeviceObservations::new(firmware.as_bytes().to_vec()))
                .unwrap();
        assert_eq!(
            profile.capability(Capability::Admin).support,
            Support::Unknown
        );
        assert!(!profile.sm2_uses_p1363_signatures());
        assert!(profile
            .warnings()
            .contains(&CompatibilityWarning::LatestKnownFallback));
        assert!(profile.admin_configuration_layout().is_err());
        assert_eq!(
            profile
                .management_key_support(ManagementKeyAlgorithm::Aes192)
                .support,
            Support::Unknown
        );
    }
}

const MAP_3_1: [u8; 10] = [1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x15, 0x54, 0xe2, 0xe3];
const MAP_4_0: [u8; 16] = [
    1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x15, 0x54, 0xe3, 0xe6, 0xe2, 0xe5, 0xe8, 0xe9, 0xe4, 0xe7,
];

fn profile_with_map(firmware: &str, map: &[u8]) -> DeviceProfile {
    let mut observed = DeviceObservations::new(firmware.as_bytes().to_vec());
    observed.algorithm_config = Some(AlgorithmConfig::parse(map).unwrap());
    DeviceProfile::from_observations(observed).unwrap()
}

#[test]
fn observed_extension_ids_require_a_known_series() {
    for (firmware, map, expected) in [
        ("3.1.2", &MAP_3_1[..], Support::Supported),
        ("4.0.7", &MAP_4_0[..], Support::Supported),
        ("3.2.0", &MAP_3_1[..], Support::Unknown),
        ("4.1.0", &MAP_4_0[..], Support::Unknown),
    ] {
        let profile = profile_with_map(firmware, map);
        assert_eq!(
            profile.key_algorithm_support(Algorithm::MlDsa65).support,
            expected
        );
        assert_eq!(
            profile.streaming_signing_support(Algorithm::Sm2).support,
            expected
        );
    }
}

#[test]
fn firmware_4_0_resolves_the_final_map_and_validates_custom_ids() {
    let algorithms = [
        (Algorithm::MlDsa44, 0xe2),
        (Algorithm::MlKem512, 0xe5),
        (Algorithm::Ed448, 0xe8),
        (Algorithm::X448, 0xe9),
        (Algorithm::MlDsa87, 0xe4),
        (Algorithm::MlKem1024, 0xe7),
    ];
    for (firmware, map, expected) in [
        ("3.1.2", &MAP_3_1[..], Support::Unsupported),
        ("4.0.0", &MAP_3_1[..], Support::Unknown),
        ("4.0.0", &MAP_4_0[..], Support::Supported),
        ("4.0.7-dev", &MAP_4_0[..], Support::Supported),
        ("4.1.0", &MAP_4_0[..], Support::Unknown),
        ("4.0.0", &[0; 16][..], Support::Unsupported),
    ] {
        let profile = profile_with_map(firmware, map);
        assert_eq!(profile.algorithm_config().unwrap().raw(), map);
        for (algorithm, id) in algorithms {
            assert_eq!(profile.key_algorithm_support(algorithm).support, expected);
            assert_eq!(
                profile.algorithm_wire_id(algorithm),
                (expected == Support::Supported).then_some(id)
            );
            if expected == Support::Supported {
                assert_eq!(profile.algorithm_from_wire_id(id), Some(algorithm));
            }
        }
    }
    for (firmware, map, dsa, kem) in [
        ("3.1.2", &MAP_3_1[..], 0xe2, 0xe3),
        ("4.0.0", &MAP_4_0[..], 0xe3, 0xe6),
    ] {
        let profile = profile_with_map(firmware, map);
        assert_eq!(
            profile.algorithm_from_wire_id(dsa),
            Some(Algorithm::MlDsa65)
        );
        assert_eq!(
            profile.algorithm_from_wire_id(kem),
            Some(Algorithm::MlKem768)
        );
    }
    let mut custom = MAP_4_0;
    custom[15] = 0x06;
    let profile = profile_with_map("4.0.0", &custom);
    assert_eq!(
        profile.algorithm_from_wire_id(0x06),
        Some(Algorithm::MlKem1024)
    );
    assert!(profile
        .validate_algorithm_config_write(profile.algorithm_config().unwrap())
        .is_ok());
    for invalid in [MAP_4_0[9], 0, 0x03, 0xff] {
        custom[15] = invalid;
        assert!(AlgorithmConfig::parse(&custom).is_err());
    }
}

#[test]
fn firmware_4_0_requires_the_observed_map_to_decode_configurable_ids() {
    let profile =
        DeviceProfile::from_observations(DeviceObservations::new(b"4.0.0".to_vec())).unwrap();
    let partial = profile_with_map("4.0.0", &MAP_3_1);
    for profile in [&profile, &partial] {
        assert_eq!(profile.algorithm_wire_id(Algorithm::Ed25519), None);
        assert_eq!(profile.algorithm_from_wire_id(0xe0), None);
        assert_eq!(
            profile.algorithm_from_wire_id(0x11),
            Some(Algorithm::EccP256)
        );
    }
}

#[test]
fn disabled_maps_only_identify_existing_keys_with_valid_4_0_evidence() {
    let mut map = MAP_4_0;
    map[0] = 0;
    let mut legacy = MAP_3_1;
    legacy[0] = 0;
    for profile in [
        profile_with_map("3.1.2", &legacy),
        profile_with_map("3.1.2", &map),
        profile_with_map("4.1.0", &map),
        profile_with_map("4.0.0", &map[..15]),
        profile_with_map("4.0.0", &[&map[..], &[0xab]].concat()),
    ] {
        assert_eq!(profile.algorithm_from_wire_id(0xe0), None);
    }
    for invalid in [0, 3, 7, 0x0a, 0x11, 0x14, 0xff, map[12]] {
        map[15] = invalid;
        let profile = profile_with_map("4.0.0", &map);
        // A conflict anywhere invalidates the entire extension map.
        assert_eq!(profile.algorithm_from_wire_id(0xe0), None);
        assert_eq!(profile.algorithm_from_wire_id(0xe8), None);
        assert_eq!(
            profile.algorithm_from_wire_id(0x11),
            Some(Algorithm::EccP256)
        );
        assert_eq!(profile.algorithm_config().unwrap().raw(), map);
    }
}
