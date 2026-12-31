use canokey::compatibility::{
    AlgorithmConfig, Capability, CompatibilityWarning, DeviceObservations, DeviceProfile, Evidence,
    PivApplicationVersion, Support,
};
use canokey::piv::*;
use canokey::protocol::{ErrorKind, SecretBytes};
fn profile(v: &str) -> DeviceProfile {
    let mut o = DeviceObservations::new(v.as_bytes().to_vec());
    o.piv_version = Some(PivApplicationVersion([5, 0, 0]));
    DeviceProfile::from_observations(o).unwrap()
}
fn access() -> Access {
    Access::Management(ManagementAuthentication::external(
        ManagementKey::from_bytes(ManagementKeyAlgorithm::Tdes, &[42; 24]).unwrap(),
    ))
}
#[test]
fn baseline_13_keys_and_pin_use_short_apdus_with_explicit_le() {
    let p = profile("1.3");
    for a in [Algorithm::Rsa2048, Algorithm::EccP256, Algorithm::EccP384] {
        let mut op = generate_key(
            &p,
            KeyParameters::new(Slot::Authentication, a),
            access(),
            Default::default(),
        )
        .unwrap();
        op.start().unwrap();
        assert_eq!(
            op.command().unwrap().as_bytes(),
            &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8, 0]
        );
        op.advance(&[0x90, 0]).unwrap();
        assert_eq!(
            op.command().unwrap().as_bytes(),
            &[0, 0x87, 3, 0x9b, 4, 0x7c, 2, 0x81, 0, 0]
        );
        op.advance(&[0x7c, 10, 0x81, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x90, 0])
            .unwrap();
        op.advance(&[0x90, 0]).unwrap();
        assert_eq!(
            op.command().unwrap().as_bytes(),
            &[
                0,
                0x47,
                0,
                0x9a,
                5,
                0xac,
                3,
                0x80,
                1,
                p.algorithm_wire_id(a).unwrap(),
                0
            ]
        );
        op.cancel();
        assert!(op.command().is_err());
    }
    let mut op = verify_pin(&p, Pin::from_bytes(b"123456").unwrap(), Default::default()).unwrap();
    op.start().unwrap();
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(
        op.command().unwrap().as_bytes(),
        b"\0\x20\0\x80\x08123456\xff\xff\0"
    );
    let mut params = KeyParameters::new(Slot::Signature, Algorithm::EccP256);
    params.pin_policy = PinPolicy::Always;
    assert_eq!(
        generate_key(&p, params, access(), Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    assert!(write_object(
        &p,
        ObjectId::certificate(Slot::Signature),
        SecretBytes::new(vec![0; 100]),
        access(),
        Default::default()
    )
    .is_ok());
}
#[test]
fn confirmed_2x_extension_flag_is_owned_and_never_faked_as_ee_bytes() {
    let original = profile("2.0.0");
    assert_eq!(
        original.algorithm_config_read_support().support,
        Support::Unsupported
    );
    assert_eq!(
        original.key_algorithm_support(Algorithm::Rsa4096).support,
        Support::Unknown
    );
    let enabled = original.with_legacy_piv_extensions(true).unwrap();
    let disabled = enabled.with_legacy_piv_extensions(false).unwrap();
    assert_eq!(original.legacy_piv_extensions(), None);
    assert_eq!(enabled.legacy_piv_extensions(), Some(true));
    assert!(enabled.algorithm_config().is_none());
    for (a, id) in [
        (Algorithm::Rsa3072, 0x50),
        (Algorithm::Rsa4096, 0x51),
        (Algorithm::Secp256k1, 0x53),
        (Algorithm::Sm2, 0x54),
    ] {
        assert_eq!(enabled.algorithm_wire_id(a), Some(id));
        assert_eq!(enabled.key_algorithm_support(a).support, Support::Supported);
        assert_eq!(
            enabled.key_algorithm_support(a).evidence,
            Evidence::Observed
        );
        assert!(generate_key(
            &enabled,
            KeyParameters::new(Slot::Signature, a),
            access(),
            Default::default()
        )
        .is_ok());
        assert_eq!(
            disabled.key_algorithm_support(a).support,
            Support::Unsupported
        );
    }
    assert_eq!(
        enabled.capability(Capability::AlgorithmExtensions).support,
        Support::Supported
    );
    assert_eq!(
        disabled.capability(Capability::AlgorithmExtensions).support,
        Support::Unsupported
    );
    for v in ["1.3", "1.6.2", "3.0.0", "3.1.0", "3.1.0-dev", "unknown"] {
        assert!(profile(v).with_legacy_piv_extensions(true).is_err());
    }
    assert_eq!(
        read_algorithm_config(&enabled, Access::None, Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    // Existing Ed/X private-operation fix gates remain independent of enablement.
    assert_eq!(
        enabled.key_algorithm_support(Algorithm::X25519).support,
        Support::Unsupported
    );
}

#[test]
fn legacy_reset_never_exhausts_retries_or_assumes_select_logged_out() {
    let p = profile("1.3");
    assert_eq!(
        p.capability(Capability::PivSelectResetsAuthentication)
            .support,
        Support::Unsupported
    );
    let mut op = reset_piv(&p, Default::default()).unwrap();
    op.start().unwrap();
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0xfb, 0, 0, 0]);
    assert_eq!(
        op.advance(&[0x69, 0x82]).unwrap_err().kind,
        ErrorKind::SecurityStatusNotSatisfied
    );
    assert!(op.command().is_err());
}

#[test]
fn legacy_rsa_fallback_uses_one_extended_command_and_keeps_the_card_error() {
    let mut extended = canokey::protocol::OperationOptions::default();
    extended.exchange.allow_extended = true;
    extended.exchange.max_command_bytes = 1024;
    for (version, id) in [("2.0.1", 0x51), ("3.0.0", 0x16), ("3.0.3", 0x16)] {
        let profile = profile(version);
        let algorithm = Algorithm::Rsa4096;
        let input = || SecretBytes::new(vec![42; 512]);
        assert_eq!(
            profile.key_algorithm_support(algorithm).support,
            Support::Unknown
        );
        let status = profile.piv_sign_decrypt_algorithm_support(algorithm);
        assert_eq!(
            (status.support, status.evidence),
            (Support::Supported, Evidence::FirmwareMatrix)
        );
        assert_eq!(
            decrypt(
                &profile,
                Slot::KeyManagement,
                algorithm,
                input(),
                Access::Existing,
                extended
            )
            .unwrap_err()
            .kind,
            ErrorKind::CapabilityUnknown
        );
        assert_eq!(
            decrypt_with_legacy_defaults(
                &profile,
                Slot::KeyManagement,
                algorithm,
                input(),
                Access::Existing,
                Default::default()
            )
            .unwrap_err()
            .kind,
            ErrorKind::LimitExceeded
        );
        let mut op = decrypt_with_legacy_defaults(
            &profile,
            Slot::KeyManagement,
            algorithm,
            input(),
            Access::Existing,
            extended,
        )
        .unwrap();
        op.start().unwrap();
        let command = op.command().unwrap().as_bytes();
        assert_eq!(&command[..7], &[0, 0x87, id, 0x9d, 0, 2, 10]);
        assert_eq!(
            &command[7..17],
            &[0x7c, 0x82, 2, 6, 0x82, 0, 0x81, 0x82, 2, 0]
        );
        assert_eq!(&command[529..], &[1, 0]);
        let error = op.advance(&[0x6a, 0x86]).unwrap_err();
        assert_eq!(error.status_word.unwrap().raw(), 0x6a86);
        assert_eq!(error.phase, canokey::protocol::Phase::Command);
        assert!(op.command().is_err());
    }
}

#[test]
fn firmware_302_ed25519_signs_only_the_exact_message_width() {
    let p = profile("3.0.2");
    let sign = |len| {
        sign_with_legacy_defaults(
            &p,
            Slot::Signature,
            Algorithm::Ed25519,
            SignInput::Message(SecretBytes::new(vec![42; len])),
            Access::None,
            Default::default(),
        )
    };
    assert_eq!(sign(31).unwrap_err().kind, ErrorKind::InvalidArgument);
    assert_eq!(sign(33).unwrap_err().kind, ErrorKind::LimitExceeded);
    let mut op = sign(32).unwrap();
    op.start().unwrap();
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(
        &op.command().unwrap().as_bytes()[..11],
        &[0, 0x87, 0xe0, 0x9c, 38, 0x7c, 36, 0x82, 0, 0x81, 32]
    );
}

#[test]
fn legacy_ed25519_fallback_preserves_firmware_gates_and_observed_ids() {
    let algorithm = Algorithm::Ed25519;
    let message = || SignInput::Message(SecretBytes::new(b"message".to_vec()));
    for (version, expected) in [
        ("2.0.1", Support::Unsupported),
        ("3.0.0", Support::Unsupported),
        ("3.0.1", Support::Supported),
        ("3.0.3", Support::Supported),
        ("3.1.0", Support::Unknown),
        ("3.2.0", Support::Unknown),
    ] {
        let profile = profile(version);
        assert_eq!(
            profile
                .piv_sign_decrypt_algorithm_support(algorithm)
                .support,
            expected,
            "{version}"
        );
    }
    let legacy = profile("2.0.1").with_legacy_piv_extensions(false).unwrap();
    assert_eq!(
        legacy
            .piv_sign_decrypt_algorithm_support(Algorithm::Rsa4096)
            .support,
        Support::Unsupported
    );

    for observed in [None, Some(0x55)] {
        let mut observations = DeviceObservations::new(b"3.0.3".to_vec());
        observations.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        if let Some(id) = observed {
            observations.algorithm_config =
                Some(AlgorithmConfig::parse(&[1, id, 5, 0x16, 0xe1, 0x53, 0x54]).unwrap());
        } else {
            observations
                .warnings
                .push(CompatibilityWarning::OptionalCommandNeedsAuthentication(
                    "algorithm_config",
                ));
        }
        let profile = DeviceProfile::from_observations(observations).unwrap();
        let mut op = sign_with_legacy_defaults(
            &profile,
            Slot::Signature,
            algorithm,
            message(),
            Access::Pin(Pin::from_bytes(b"123456").unwrap()),
            Default::default(),
        )
        .unwrap();
        op.start().unwrap();
        op.advance(&[0x90, 0]).unwrap();
        assert_eq!(&op.command().unwrap().as_bytes()[..4], &[0, 0x20, 0, 0x80]);
        op.advance(&[0x90, 0]).unwrap();
        assert_eq!(
            &op.command().unwrap().as_bytes()[..4],
            &[0, 0x87, observed.unwrap_or(0xe0), 0x9c]
        );
        let mut response = vec![0x7c, 66, 0x82, 64];
        response.extend([0x42; 64]);
        response.extend([0x90, 0]);
        op.advance(&response).unwrap();
        assert_eq!(op.result().unwrap().as_bytes(), &[0x42; 64]);
        if observed.is_none() {
            let parameters = KeyParameters::new(Slot::Signature, algorithm);
            assert_eq!(
                generate_key(&profile, parameters, access(), Default::default())
                    .unwrap_err()
                    .kind,
                ErrorKind::CapabilityUnknown
            );
            let parameters = KeyParameters::new(Slot::Signature, algorithm);
            assert_eq!(
                import_key(
                    &profile,
                    parameters,
                    PrivateKeyMaterial::ed25519_seed(&[1; 32]).unwrap(),
                    access(),
                    Default::default()
                )
                .unwrap_err()
                .kind,
                ErrorKind::CapabilityUnknown
            );
        }
    }

    let mut observations = DeviceObservations::new(b"3.0.3".to_vec());
    observations.piv_version = Some(PivApplicationVersion([5, 7, 0]));
    observations.algorithm_config = Some(AlgorithmConfig::parse(&[0; 7]).unwrap());
    let disabled = DeviceProfile::from_observations(observations).unwrap();
    assert_eq!(
        sign_with_legacy_defaults(
            &disabled,
            Slot::Signature,
            algorithm,
            message(),
            Access::None,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::UnsupportedFeature
    );
}

#[test]
fn piv_reselection_clears_authentication_on_2_x_and_3_0_x() {
    for firmware in ["2.0.0", "2.0.1", "3.0.0", "3.0.3"] {
        assert_eq!(
            profile(firmware)
                .capability(Capability::PivSelectResetsAuthentication)
                .support,
            Support::Supported
        );
    }
}
