#[allow(dead_code)]
mod support;
use canokey_piv::*;
use canokey_protocol::{ErrorKind, Step};
use support::*;

#[test]
fn firmware_310_f9_metadata_and_certificate_are_read_only() {
    let mut op = read_attestation_metadata(&profile("3.1.0"), Default::default()).unwrap();
    selected(&mut op);
    assert_eq!(op.command().unwrap().as_bytes(), hex("00f700f9"));
    let mut data = hex("0101110202010103010204438641");
    data.extend(hex(P256_POINT));
    data.extend(hex("9000"));
    assert_eq!(op.advance(&data).unwrap(), Step::Done);
    let fields = op.take_result().unwrap();
    assert_eq!(fields.algorithm_id, Some(0x11));
    assert!(fields.public_key.is_some());
    assert_eq!(
        fields.origin,
        Some(KnownOrUnknown::Known(KeyOrigin::Imported))
    );

    let mut op = read_attestation_certificate(&profile("3.1.0"), Default::default()).unwrap();
    selected(&mut op);
    assert_eq!(
        op.command().unwrap().as_bytes(),
        hex("00cb3fff055c035fff0100")
    );
    // Container framing fixture; not a valid X.509 certificate.
    op.advance(&hex("530970023000710100fe009000")).unwrap();
    assert_eq!(op.take_result().unwrap().der(), hex("3000"));
}

#[test]
fn firmware_303_f9_is_rejected_before_io() {
    assert_eq!(
        read_attestation_metadata(&profile("3.0.3"), Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    assert_eq!(
        read_attestation_certificate(&profile("3.0.3"), Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
}

#[test]
fn firmware_310_f9_missing_and_malformed_are_distinct() {
    let mut op = read_attestation_metadata(&profile("3.1.0"), Default::default()).unwrap();
    selected(&mut op);
    assert_eq!(
        op.advance(&hex("6a88")).unwrap_err().kind,
        ErrorKind::NotFound
    );
    let mut op = read_attestation_metadata(&profile("3.1.0"), Default::default()).unwrap();
    selected(&mut op);
    assert_eq!(
        op.advance(&hex("0101110101119000")).unwrap_err().kind,
        ErrorKind::InvalidResponse
    );
    let mut op = read_attestation_certificate(&profile("3.1.0"), Default::default()).unwrap();
    selected(&mut op);
    assert_eq!(
        op.advance(&hex("530270009000")).unwrap_err().kind,
        ErrorKind::InvalidResponse
    );
}

#[test]
fn firmware_310_f9_generate_authenticates_and_returns_p256_public_key() {
    let mut op = generate_attestation_key(
        &profile("3.1.0"),
        AttestationKeyParameters::default(),
        access(),
        Default::default(),
    )
    .unwrap();
    authenticate(&mut op);
    assert_eq!(
        op.command().unwrap().as_bytes(),
        hex("004700f905ac03800111")
    );
    let mut response = hex("7f49438641");
    response.extend(hex(P256_POINT));
    response.extend(hex("9000"));
    assert_eq!(op.advance(&response).unwrap(), Step::Done);
    let public = op.take_result().unwrap();
    assert_eq!(public.algorithm(), Algorithm::EccP256);
    assert!(!public.to_spki_der().unwrap().is_empty());
}

#[test]
fn firmware_310_f9_import_owns_scalar_and_does_not_retry_failures() {
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let material = PrivateKeyMaterial::ec_scalar(Algorithm::EccP256, &scalar).unwrap();
    let mut op = import_attestation_key(
        &profile("3.1.0"),
        AttestationKeyParameters {
            pin_policy: PinPolicy::Never,
            touch_policy: TouchPolicy::Never,
        },
        material,
        access(),
        Default::default(),
    )
    .unwrap();
    authenticate(&mut op);
    let mut expected = hex("00fe11f9280620");
    expected.extend(scalar);
    expected.extend(hex("aa0101ab0101"));
    assert_eq!(op.command().unwrap().as_bytes(), expected);
    assert_eq!(
        op.advance(&hex("6982")).unwrap_err().kind,
        ErrorKind::SecurityStatusNotSatisfied
    );
    assert!(op.command().is_err());
}

#[test]
fn f9_provisioning_rejects_legacy_missing_management_and_non_p256_before_io() {
    for version in ["3.0.3", "1.6.1"] {
        assert_eq!(
            generate_attestation_key(
                &profile(version),
                Default::default(),
                access(),
                Default::default()
            )
            .unwrap_err()
            .kind,
            ErrorKind::UnsupportedFeature
        );
        let material = PrivateKeyMaterial::ec_scalar(Algorithm::EccP256, &[1; 32]).unwrap();
        assert_eq!(
            import_attestation_key(
                &profile(version),
                Default::default(),
                material,
                access(),
                Default::default()
            )
            .unwrap_err()
            .kind,
            ErrorKind::UnsupportedFeature
        );
    }
    assert!(generate_attestation_key(
        &profile("3.1.0"),
        Default::default(),
        Access::None,
        Default::default()
    )
    .is_err());
    let material = PrivateKeyMaterial::ec_scalar(Algorithm::EccP384, &[1; 48]).unwrap();
    assert_eq!(
        import_attestation_key(
            &profile("3.1.0"),
            Default::default(),
            material,
            access(),
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
}

#[test]
fn firmware_4_0_f9_requires_p384_for_both_provisioning_commands() {
    let profile = profile_4_0();
    let mut generate =
        generate_attestation_key(&profile, Default::default(), access(), Default::default())
            .unwrap();
    authenticate(&mut generate);
    assert_eq!(
        generate.command().unwrap().as_bytes(),
        hex("004700f905ac03800114")
    );
    let mut response = hex("7f49638661");
    response.extend(hex(concat!(
        "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f9000"
    )));
    assert_eq!(generate.advance(&response).unwrap(), Step::Done);
    assert_eq!(
        generate.take_result().unwrap().algorithm(),
        Algorithm::EccP384
    );

    let import = |algorithm, bytes: &[u8]| {
        import_attestation_key(
            &profile,
            Default::default(),
            PrivateKeyMaterial::ec_scalar(algorithm, bytes).unwrap(),
            Access::Existing,
            Default::default(),
        )
    };
    assert_eq!(
        import(Algorithm::EccP256, &[1; 32]).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );
    let mut op = import(Algorithm::EccP384, &[1; 48]).unwrap();
    op.start().unwrap();
    let mut expected = hex("00fe14f9320630");
    expected.extend([1; 48]);
    assert_eq!(op.command().unwrap().as_bytes(), expected);
    assert_eq!(op.advance(&hex("9000")).unwrap(), Step::Done);
}
