#![cfg(all(
    feature = "ctap",
    feature = "piv",
    feature = "openpgp",
    feature = "oath"
))]
//! Cross-applet tests starting from the public, read-only Admin probe.
use canokey::{
    admin::{self, Applet, ConfigurationPatch, Request},
    ctap, ndef, oath, openpgp, piv, AppletFeature, Capability,
    ConnectionMedium::{self, *},
    DeviceKind, DeviceProfile, ErrorKind, Evidence, ProbeMode, ProbeOptions, Step, Support,
};

const OK: &[u8] = &[0x90, 0];

fn probe(model: &str, medium: ConnectionMedium) -> DeviceProfile {
    let mut op = canokey::probe_device(ProbeOptions {
        mode: ProbeMode::Minimal,
        ..Default::default()
    })
    .unwrap()
    .with_medium(medium)
    .unwrap();
    op.start().unwrap();
    op.advance(OK).unwrap();
    op.advance(b"4.0.0\x90\0").unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x31, 1, 0, 0]);
    op.advance(&[model.as_bytes(), OK].concat()).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x32, 0, 0, 0]);
    assert_eq!(op.advance(&[1, 2, 3, 4, 0x90, 0]).unwrap(), Step::Done);
    op.take_result().unwrap()
}

fn protected(
    profile: &DeviceProfile,
    request: Request,
) -> Result<canokey::Operation<admin::Outcome>, canokey::Error> {
    admin::operation(
        profile,
        request,
        Some(admin::Pin::from_bytes(b"654321")?),
        Default::default(),
    )
}

#[test]
fn model_controls_hardware_on_identical_firmware_and_serial() {
    for (model, kind, mask) in [
        ("CanoKey Dev", DeviceKind::Dev, 0x2b),
        ("CanoKey Nano", DeviceKind::Nano, 0x2b),
        ("CanoKey Canary", DeviceKind::Canary, 0x3f),
        ("CanoKey Air", DeviceKind::Air, 0x34),
    ] {
        let p = probe(model, Unknown);
        assert_eq!(p.kind(), kind);
        assert_eq!(p.info().model(), Some(model));
        assert_eq!(p.admin_feature_mask().unwrap(), mask);
        if mask == 0x2b {
            assert_eq!(p.capabilities().touch, Support::Supported);
            assert!(protected(
                &p,
                Request::Configure(ConfigurationPatch {
                    led_on: Some(true),
                    webusb_landing: Some(true),
                    ..Default::default()
                })
            )
            .is_ok());
            assert_eq!(
                p.with_medium(Nfc).unwrap_err().kind,
                ErrorKind::UnsupportedFeature
            );
            assert_eq!(
                ndef::read_message_with_profile(&p, Default::default())
                    .unwrap_err()
                    .kind,
                ErrorKind::UnsupportedFeature
            );
            for request in [
                Request::ResetApplet(Applet::Ndef),
                Request::Configure(ConfigurationPatch {
                    ndef_read_only: Some(false),
                    ..Default::default()
                }),
                Request::Configure(ConfigurationPatch {
                    ndef_enabled: Some(true),
                    ..Default::default()
                }),
                Request::SetNfc(true),
            ] {
                assert_eq!(
                    protected(&p, request).unwrap_err().kind,
                    ErrorKind::UnsupportedFeature
                );
            }
        }
    }
    let legacy = probe("CanoKey Canary prototype", Nfc);
    assert_eq!(legacy.kind(), DeviceKind::Unknown);
    assert_eq!(legacy.capabilities().usb, Support::Unknown);
    assert_eq!(
        legacy.capability(Capability::AdminPassConfig).evidence,
        Evidence::FirmwareMatrix
    );
    assert_eq!(
        admin::operation(&legacy, Request::FactoryReset, None, Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::CapabilityUnknown
    );
}

#[test]
fn air_rejects_usb_and_touch_before_authentication_but_retains_independent_applets() {
    let p = probe("Air", Nfc);
    assert_eq!(p.capabilities().nfc_power_on_presence, Support::Supported);
    assert_eq!(
        p.capability(Capability::AdminNfc).evidence,
        Evidence::HardwareMatrix
    );
    for request in [
        Request::NfcStatus,
        Request::SetNfc(false),
        Request::PassSlots,
        Request::SetPassConfiguration(vec![]),
        Request::ResetApplet(Applet::Pass),
        Request::KeyboardLayout,
        Request::KeyboardKeymap,
        Request::ClearKeyboardKeymap,
        Request::Configure(ConfigurationPatch {
            led_on: Some(false),
            ..Default::default()
        }),
        Request::Configure(ConfigurationPatch {
            webusb_landing: Some(false),
            ndef_enabled: Some(true),
            ..Default::default()
        }),
        Request::Configure(ConfigurationPatch {
            feature_mask: 0x21,
            feature_values: 0x20,
            ..Default::default()
        }),
    ] {
        assert_eq!(
            protected(&p, request).unwrap_err().kind,
            ErrorKind::UnsupportedFeature
        );
    }
    assert!(ndef::read_capability_with_profile(&p, Default::default()).is_ok());
    assert!(protected(&p, Request::ResetApplet(Applet::Ctap)).is_ok());
    assert_eq!(
        openpgp::operation(
            &p,
            openpgp::Request::WriteData(openpgp::DataWrite::TouchCacheTime(10)),
            None,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::UnsupportedFeature
    );
    let mut op = protected(
        &p,
        Request::Configure(ConfigurationPatch {
            ndef_enabled: Some(true),
            feature_mask: 0x04,
            feature_values: 0x04,
            ..Default::default()
        }),
    )
    .unwrap();
    op.start().unwrap();
    op.advance(OK).unwrap();
    op.advance(OK).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x42, 0, 0, 0]);
    op.advance(&[0, 0, 0, 1, 0, 0x1b, 0x90, 0]).unwrap();
    // Inapplicable USB bits in the current value must survive the write.
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x40, 6, 0x1f]);
    assert_eq!(op.advance(OK).unwrap(), Step::Done);
}

#[test]
fn air_oath_calculates_without_pass() {
    let p = probe("CanoKey Air", Nfc);
    let name = oath::Name::from_bytes(b"test").unwrap();
    for request in [
        oath::Request::SetDefault {
            slot: oath::DefaultSlot::Short,
            append_enter: false,
            name: name.clone(),
        },
        oath::Request::ChallengeResponseHmac {
            slot: oath::HmacSlot::Short,
            challenge: vec![1, 2],
        },
    ] {
        assert_eq!(
            oath::operation(&p, request, None, Default::default())
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedFeature
        );
    }
    assert!(oath::operation(&p, oath::Request::GetSerial, None, Default::default()).is_ok());
    let mut op = oath::operation(
        &p,
        oath::Request::Calculate {
            name,
            kind: oath::Kind::Hotp,
            algorithm: oath::Algorithm::Sha1,
            challenge: None,
            format: oath::Format::Truncated,
        },
        None,
        Default::default(),
    )
    .unwrap();
    op.start().unwrap();
    op.advance(b"\x79\x03\x06\x01\0\x71\x0812345678\x90\0")
        .unwrap();
    assert_eq!(
        op.command().unwrap().as_bytes(),
        b"\0\xa2\0\x01\x06\x71\x04test"
    );
    assert_eq!(
        op.advance(&[0x76, 5, 6, 0, 0, 0, 42, 0x90, 0]).unwrap(),
        Step::Done
    );
    let oath::Outcome::Calculations(codes) = op.take_result().unwrap() else {
        panic!()
    };
    assert_eq!(codes[0].decimal().unwrap().as_bytes(), b"000042");
}

#[test]
fn feature_availability_is_distinct_from_current_switches() {
    let dev = probe("Dev", Usb).with_available_features(0x0a).unwrap();
    assert_eq!(dev.admin_feature_mask().unwrap(), 0x0a);
    assert_eq!(
        protected(
            &dev,
            Request::Configure(ConfigurationPatch {
                feature_mask: 1,
                ..Default::default()
            })
        )
        .unwrap_err()
        .kind,
        ErrorKind::UnsupportedFeature
    );
    let p = probe("Canary", Nfc)
        .with_applet_configuration(false, 0x02)
        .unwrap();
    assert_eq!(
        p.applet_enabled(AppletFeature::OpenPgpUsb).support,
        Support::Supported
    );
    assert_eq!(
        p.applet_enabled(AppletFeature::OpenPgpNfc).support,
        Support::Unsupported
    );
    assert_eq!(
        p.with_medium(Unknown)
            .unwrap()
            .capability(Capability::OpenPgp)
            .support,
        Support::Unknown
    );
    assert_eq!(p.capability(Capability::Nfc).support, Support::Supported);
    assert_eq!(
        p.capability(Capability::AdminNfc).support,
        Support::Supported
    );
    assert_eq!(
        p.capability(Capability::OpenPgp).support,
        Support::Unsupported
    );
    assert_eq!(
        p.with_medium(Usb)
            .unwrap()
            .capability(Capability::OpenPgp)
            .support,
        Support::Supported
    );
    assert_eq!(
        piv::get_pin_status(&p, Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    assert_eq!(
        ctap::for_profile::<()>(&p, || panic!("disabled WebAuthn"))
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    assert_eq!(
        ndef::write_message_with_profile(&p, b"test", Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedFeature
    );
    assert!(protected(
        &p,
        Request::Configure(ConfigurationPatch {
            feature_mask: 0x34,
            feature_values: 0x34,
            ..Default::default()
        })
    )
    .is_ok());
}

#[test]
fn reset_preserves_blocked_pin_and_card_presence_checks() {
    let canary = probe("Canary", Nfc);
    let reset =
        |p: &DeviceProfile| admin::operation(p, Request::FactoryReset, None, Default::default());
    assert_eq!(
        reset(&canary).unwrap_err().kind,
        ErrorKind::UnsupportedFeature
    );
    assert_eq!(
        reset(&probe("Canary", Unknown)).unwrap_err().kind,
        ErrorKind::CapabilityUnknown
    );
    for p in [probe("Canary", Usb), probe("Air", Nfc)] {
        let mut op = reset(&p).unwrap();
        op.start().unwrap();
        op.advance(OK).unwrap();
        assert_eq!(op.command().unwrap().as_bytes(), b"\0\x50\0\0\x05RESET");
        assert_eq!(
            op.advance(&[0x69, 0x85]).unwrap_err().kind,
            ErrorKind::ConditionsNotSatisfied
        );
        assert!(op.command().is_err());
    }
}

#[test]
fn canary_selects_by_medium_and_never_replays_ctap() {
    let standard = b"\x00\xa4\x04\x00\x08\xa0\0\0\x06\x47\x2f\0\x01";
    for link in [Usb, Nfc] {
        let p = probe("CanoKey Canary", link);
        let mut op = ctap::for_profile(&p, || ctap::get_info(Default::default())).unwrap();
        op.start().unwrap();
        if link == Usb {
            assert_eq!(
                op.command().unwrap().as_bytes(),
                b"\0\xa4\x04\0\x08\xf0CANOFID"
            );
            op.advance(&[0x6a, 0x82]).unwrap();
        }
        assert_eq!(op.command().unwrap().as_bytes(), standard);
        op.advance(OK).unwrap();
        assert_eq!(op.command().unwrap().as_bytes(), &[0x80, 0x10, 0, 0, 1, 4]);
        op.advance(&[0x6a, 0x82]).unwrap_err();
        assert!(op.command().is_err());
    }
}

#[test]
fn air_uses_nfc_presence_for_piv_but_has_no_openpgp_button() {
    use canokey::compatibility::{DeviceObservations, PivApplicationVersion};
    let mut observations = DeviceObservations::new(b"4.0.0".to_vec());
    observations.model = Some("CanoKey Air".into());
    observations.piv_version = Some(PivApplicationVersion([6, 1, 0]));
    let profile = DeviceProfile::from_observations(observations)
        .unwrap()
        .with_medium(Nfc)
        .unwrap();
    let mut key = piv::KeyParameters::new(piv::Slot::Signature, piv::Algorithm::EccP256);
    let generate =
        |key| piv::generate_key(&profile, key, piv::Access::Existing, Default::default());
    assert!(generate(key).is_ok());
    for (policy, encoded) in [(piv::TouchPolicy::Always, 2), (piv::TouchPolicy::Cached, 3)] {
        key.touch_policy = policy;
        let mut op = generate(key).unwrap();
        op.start().unwrap();
        assert_eq!(
            op.command().unwrap().as_bytes(),
            &[0, 0x47, 0, 0x9c, 8, 0xac, 6, 0x80, 1, 0x11, 0xab, 1, encoded]
        );
    }
    assert_eq!(
        openpgp::operation(
            &profile,
            openpgp::Request::ReadData(0x7f74),
            None,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::UnsupportedFeature
    );
}

#[test]
fn ctap_reset_is_limited_to_the_product_reset_transport() {
    let reset =
        |model, link| ctap::for_profile(&probe(model, link), || ctap::reset(Default::default()));
    assert_eq!(
        reset("Canary", Nfc).unwrap_err().kind,
        ErrorKind::UnsupportedFeature
    );
    assert_eq!(
        reset("Canary", Unknown).unwrap_err().kind,
        ErrorKind::CapabilityUnknown
    );
    assert_eq!(
        reset("Canary", Usb)
            .unwrap()
            .with_medium(Nfc)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidArgument
    );
    for (model, link, aid) in [
        ("Canary", Usb, ctap::FIDO2_USB_AID),
        ("Air", Nfc, ctap::FIDO2_AID),
    ] {
        let mut op = reset(model, link).unwrap();
        op.start().unwrap();
        assert_eq!(&op.command().unwrap().as_bytes()[5..], &aid);
        op.advance(OK).unwrap();
        assert_eq!(op.command().unwrap().as_bytes(), &[0x80, 0x10, 0, 0, 1, 7]);
        let error = op.advance(&[0x27, 0x90, 0]).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ConditionsNotSatisfied);
        assert!(op.command().is_err());
    }
}
