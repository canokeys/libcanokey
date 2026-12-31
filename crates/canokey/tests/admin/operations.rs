use canokey::admin::*;
use canokey::compatibility::{DeviceObservations, DeviceProfile};
use canokey::protocol::{
    ErrorKind, Operation, OperationOptions, SecretBytes, SecretReference, Step,
};
fn profile() -> DeviceProfile {
    DeviceProfile::from_observations(DeviceObservations::new(b"3.1.0".to_vec())).unwrap()
}
fn pin() -> Pin {
    Pin::from_bytes(b"654321").unwrap()
}
fn begin(request: Request, authenticate: bool) -> Operation<Outcome> {
    let mut op = operation(
        &profile(),
        request,
        authenticate.then(pin),
        Default::default(),
    )
    .unwrap();
    assert_eq!(op.start().unwrap(), Step::Exchange);
    assert_eq!(
        op.command().unwrap().as_bytes(),
        &[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0]
    );
    op.advance(&[0x90, 0]).unwrap();
    if authenticate {
        assert_eq!(op.command().unwrap().as_bytes(), b"\0\x20\0\0\x06654321");
        op.advance(&[0x90, 0]).unwrap();
    }
    op
}
#[test]
fn patch_preserves_unknowns_and_retains_partial_writes() {
    let mut op = begin(
        Request::Configure(ConfigurationPatch {
            led_on: Some(false),
            ndef_enabled: Some(false),
            ..Default::default()
        }),
        true,
    );
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x42, 0, 0, 0]);
    op.advance(&[1, 0x88, 0, 1, 1, 0xbf, 0x90, 0]).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x40, 1, 0]);
    assert!(op.progress().unwrap().reprobe_required);
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x40, 4, 0]);
    assert_eq!(
        op.advance(&[0x69, 0x85]).unwrap_err().kind,
        ErrorKind::ConditionsNotSatisfied
    );
    assert_eq!(op.progress().unwrap().confirmed_writes, 1);
    assert!(op.command().is_err());
}
#[test]
fn unknown_feature_bits_block_all_patch_writes() {
    let mut op = begin(
        Request::Configure(ConfigurationPatch {
            led_on: Some(false),
            feature_mask: 1,
            feature_values: 0,
            ..Default::default()
        }),
        true,
    );
    assert_eq!(
        op.advance(&[1, 0, 0, 1, 1, 0xff, 0x90, 0])
            .unwrap_err()
            .kind,
        ErrorKind::UnsupportedProtocolVersion
    );
    assert_eq!(op.progress().unwrap().confirmed_writes, 0);
    assert!(!op.progress().unwrap().reprobe_required);
}
#[test]
fn no_op_patch_and_ndef_read_only_encoding() {
    let mut op = begin(Request::Configure(ConfigurationPatch::default()), true);
    assert_eq!(
        op.advance(&[1, 9, 0, 1, 1, 0xff, 0x90, 0]).unwrap(),
        Step::Done
    );
    assert!(!op.result().unwrap().reprobe_required);
    let mut op = begin(
        Request::Configure(ConfigurationPatch {
            ndef_read_only: Some(true),
            ..Default::default()
        }),
        true,
    );
    op.advance(&[1, 0, 0, 1, 1, 0x3f, 0x90, 0]).unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 8, 1, 0]);
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.take_result().unwrap().confirmed_writes, 1);
}
#[test]
fn pin_errors_are_contextual_and_never_retry() {
    let mut op = operation(
        &profile(),
        Request::VerifyPin,
        Some(pin()),
        Default::default(),
    )
    .unwrap();
    op.start().unwrap();
    op.advance(&[0x90, 0]).unwrap();
    let e = op.advance(&[0x63, 0xc2]).unwrap_err();
    assert_eq!(e.reference, Some(SecretReference::AdminPin));
    assert_eq!(e.retries_remaining, Some(2));
    assert!(op.command().is_err());
    let mut op = begin(Request::PinStatus, false);
    op.advance(&[0x63, 0xc0]).unwrap();
    assert!(matches!(
        op.result().unwrap().value,
        Value::PinStatus(PinStatus {
            blocked: true,
            retries_remaining: Some(0),
            ..
        })
    ));
    assert!(operation(
        &profile(),
        Request::FactoryReset,
        Some(pin()),
        Default::default()
    )
    .is_err());
    assert!(operation(&profile(), Request::VerifyPin, None, Default::default()).is_err());
}
#[test]
fn sm2_signed_patch_preserves_other_id() {
    let mut op = begin(
        Request::ConfigureSm2(Sm2Patch {
            curve_id: Some(-65537),
            algorithm_id: None,
        }),
        true,
    );
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x11, 0, 0, 0]);
    op.advance(&[0, 0, 0, 9, 0xff, 0xff, 0xff, 0xca, 0x90, 0])
        .unwrap();
    assert_eq!(
        op.command().unwrap().as_bytes(),
        &[0, 0x12, 0, 0, 8, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xca]
    );
    assert_eq!(
        op.advance(&[0x6c, 8]).unwrap_err().kind,
        ErrorKind::UnexpectedStatusWord
    );
    assert!(op.progress().unwrap().reprobe_required);
    for id in [0, 1, 8, 256, 259] {
        assert!(operation(
            &profile(),
            Request::ConfigureSm2(Sm2Patch {
                curve_id: Some(id),
                algorithm_id: None
            }),
            Some(pin()),
            Default::default()
        )
        .is_err());
    }
}
#[test]
fn current_sm2_defaults_can_replace_a_provisioned_pair_explicitly() {
    let modern =
        DeviceProfile::from_observations(DeviceObservations::new(b"4.0.0".to_vec())).unwrap();
    let ids = Sm2Configuration::DEFAULT_4_0;
    let mut op = operation(
        &modern,
        Request::ConfigureSm2(Sm2Patch {
            curve_id: Some(ids.curve_id),
            algorithm_id: Some(ids.algorithm_id),
        }),
        Some(pin()),
        Default::default(),
    )
    .unwrap();
    op.start().unwrap();
    op.advance(&[0x90, 0]).unwrap();
    op.advance(&[0x90, 0]).unwrap();
    op.advance(&[0, 0, 0, 9, 0xff, 0xff, 0xff, 0xca, 0x90, 0])
        .unwrap();
    assert_eq!(
        op.command().unwrap().as_bytes(),
        &[0, 0x12, 0, 0, 8, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff]
    );
    assert_eq!(op.advance(&[0x90, 0]).unwrap(), Step::Done);
    assert!(op.take_result().unwrap().reprobe_required);
}

#[test]
fn sm2_reserved_algorithms_follow_the_actual_firmware() {
    let modern =
        DeviceProfile::from_observations(DeviceObservations::new(b"4.0.1".to_vec())).unwrap();
    let configure = |device: &DeviceProfile, curve_id, id| {
        operation(
            device,
            Request::ConfigureSm2(Sm2Patch {
                curve_id,
                algorithm_id: Some(id),
            }),
            Some(pin()),
            Default::default(),
        )
    };
    for id in [-7, -8, -49, -9, -19, -35, -48, -50, -51, -53] {
        assert_eq!(
            configure(&modern, None, id).unwrap_err().kind,
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            configure(&profile(), None, id).err().map(|e| e.kind),
            matches!(id, -7 | -8 | -49).then_some(ErrorKind::InvalidArgument)
        );
    }
    assert_eq!(
        configure(&modern, Some(9), -53).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );
    // Custom IDs are signed i32 values, even when their low byte matches a fixed ID.
    for id in [-54, 0, 0xf7] {
        configure(&modern, Some(9), id).unwrap();
    }
}

#[test]
fn sm2_patch_checks_inherited_ids_before_write_and_permits_repair() {
    let device =
        DeviceProfile::from_observations(DeviceObservations::new(b"4.0.0".to_vec())).unwrap();
    let read = |curve_id, algorithm_id| {
        let mut op = operation_with_access(
            &device,
            Request::ConfigureSm2(Sm2Patch {
                curve_id,
                algorithm_id,
            }),
            Access::Existing,
            Default::default(),
        )
        .unwrap();
        op.start().unwrap();
        assert_eq!(op.command().unwrap().as_bytes(), [0, 0x11, 0, 0, 0]);
        op
    };
    let stored = [0, 0, 0, 9, 0xff, 0xff, 0xff, 0xf7, 0x90, 0];
    for curve in [9, 10] {
        let mut op = read(Some(curve), None);
        assert_eq!(
            op.advance(&stored).unwrap_err().kind,
            ErrorKind::InvalidArgument
        );
        assert!(op.command().is_err());
    }
    let mut repair = read(None, Some(-54));
    repair.advance(&stored).unwrap();
    assert_eq!(
        repair.command().unwrap().as_bytes(),
        [0, 0x12, 0, 0, 8, 0, 0, 0, 9, 0xff, 0xff, 0xff, 0xca]
    );
}

#[test]
fn read_formats_and_malformed_data() {
    let mut op = begin(Request::FlashUsage, false);
    op.advance(&[250, 1, 0x90, 0]).unwrap();
    assert!(matches!(
        op.result().unwrap().value,
        Value::FlashUsage(FlashUsage {
            used_kib: 250,
            total_kib: 1
        })
    ));
    let mut op = begin(Request::AppletUsage, false);
    let mut response = [0; 50];
    response[..6].copy_from_slice(&[0xfe, 0x80, 0x12, 0x34, 0x56, 0x78]);
    response[48] = 0x90;
    op.advance(&response).unwrap();
    let Value::AppletUsage(entries) = &op.result().unwrap().value else {
        panic!()
    };
    assert_eq!(
        entries[0],
        AppletUsage {
            applet_id: 0xfe,
            flags: 0x80,
            logical_bytes: 0x12345678
        }
    );
    for request in [
        Request::Configuration,
        Request::Sm2Configuration,
        Request::AppletUsage,
        Request::Serial,
        Request::NfcStatus,
    ] {
        let protected = matches!(request, Request::Sm2Configuration);
        assert_eq!(
            begin(request, protected)
                .advance(&[2, 0x90, 0])
                .unwrap_err()
                .kind,
            ErrorKind::InvalidResponse
        );
    }
}
#[test]
fn explicit_reset_and_change_pin() {
    let mut op = begin(Request::FactoryReset, false);
    assert_eq!(op.command().unwrap().as_bytes(), b"\0\x50\0\0\x05RESET");
    op.advance(&[0x69, 0x85]).unwrap_err();
    assert!(op.progress().unwrap().reprobe_required);
    let mut op = begin(Request::ResetApplet(Applet::Piv), true);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 4, 0, 0]);
    op.cancel();
    assert!(op.progress().is_none());
    assert!(op.command().is_err());
    let mut op = begin(
        Request::ChangePin(Pin::from_bytes(b"newpin").unwrap()),
        true,
    );
    assert_eq!(op.command().unwrap().as_bytes(), b"\0\x21\0\0\x06newpin");
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.result().unwrap().confirmed_writes, 1);
}
#[test]
fn preflight_limits_and_unknown_firmware() {
    let mut options = OperationOptions::default();
    options.exchange.max_command_bytes = 10;
    assert_eq!(
        operation(&profile(), Request::ChangePin(pin()), Some(pin()), options)
            .unwrap_err()
            .kind,
        ErrorKind::LimitExceeded
    );
    let unknown =
        DeviceProfile::from_observations(DeviceObservations::new(b"9.0.0".to_vec())).unwrap();
    assert_eq!(
        operation(&unknown, Request::Configuration, None, Default::default())
            .unwrap_err()
            .kind,
        ErrorKind::CapabilityUnknown
    );
    assert!(Configuration::parse(&[1, 0, 0, 1, 1, 0xff]).is_ok());
    assert!(Configuration::parse(&[2, 0, 0, 1, 1, 0]).is_err());
    let p = Pin::from_bytes(b"super-secret").unwrap();
    assert!(!format!("{p:?}").contains("super-secret"));
}
#[test]
fn existing_access_sends_target_without_select_or_verify() {
    let mut op = operation_with_access(
        &profile(),
        Request::SetNfc(true),
        Access::Existing,
        Default::default(),
    )
    .unwrap();
    assert_eq!(op.start().unwrap(), Step::Exchange);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x14, 1, 1]);
    assert!(op.progress().unwrap().reprobe_required);
    assert_eq!(op.advance(&[0x90, 0]).unwrap(), Step::Done);
    assert_eq!(op.result().unwrap().confirmed_writes, 1);

    let mut op = operation_with_access(
        &profile(),
        Request::SetNfc(true),
        Access::Existing,
        Default::default(),
    )
    .unwrap();
    op.start().unwrap();
    let e = op.advance(&[0x69, 0x82]).unwrap_err();
    assert_eq!(e.kind, ErrorKind::SecurityStatusNotSatisfied);
    assert!(op.command().is_err());
}
#[test]
fn existing_access_pin_status_without_select() {
    let mut op = operation_with_access(
        &profile(),
        Request::PinStatus,
        Access::Existing,
        Default::default(),
    )
    .unwrap();
    assert_eq!(op.start().unwrap(), Step::Exchange);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x20, 0, 0]);
    op.advance(&[0x63, 0xc3]).unwrap();
    assert!(matches!(
        op.result().unwrap().value,
        Value::PinStatus(PinStatus {
            verified: false,
            retries_remaining: Some(3),
            blocked: false,
        })
    ));
}
#[test]
fn access_preflight_rejections() {
    assert_eq!(
        operation_with_access(
            &profile(),
            Request::SetNfc(true),
            Access::None,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::SecurityStatusNotSatisfied
    );
    assert_eq!(
        operation_with_access(
            &profile(),
            Request::VerifyPin,
            Access::Existing,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        operation_with_access(
            &profile(),
            Request::PinStatus,
            Access::Pin(pin()),
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
}
#[test]
fn pass_slots_typed_read_golden() {
    let mut op = begin(Request::PassSlots, true);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x43, 0, 0, 0]);
    // short = STATIC with enter; long = OATH name "abc" without enter.
    op.advance(&[0x02, 0x01, 0x01, 0x03, b'a', b'b', b'c', 0x00, 0x90, 0])
        .unwrap();
    let Value::PassSlots(slots) = &op.result().unwrap().value else {
        panic!()
    };
    assert_eq!(slots.short, PassSlotState::Static { append_enter: true });
    assert_eq!(
        slots.long,
        PassSlotState::Oath {
            name: b"abc".to_vec(),
            append_enter: false
        }
    );

    // Off + HmacSha1.
    let mut op = begin(Request::PassSlots, true);
    op.advance(&[0x00, 0x03, 0x90, 0]).unwrap();
    let Value::PassSlots(slots) = &op.result().unwrap().value else {
        panic!()
    };
    assert_eq!(slots.short, PassSlotState::Off);
    assert_eq!(slots.long, PassSlotState::HmacSha1);
    // Unknown type byte remains observable and parsing continues.
    let mut op = begin(Request::PassSlots, true);
    op.advance(&[0x07, 0x00, 0x90, 0]).unwrap();
    let Value::PassSlots(slots) = &op.result().unwrap().value else {
        panic!()
    };
    assert_eq!(slots.short, PassSlotState::Unknown(0x07));
    assert_eq!(slots.long, PassSlotState::Off);
}
#[test]
fn pass_slots_malformed_reads() {
    for dump in [
        &[0x02][..],                         // truncated STATIC dump
        &[0x01, 0x05, b'a'][..],             // OATH name_len overruns the buffer
        &[][..],                             // empty response
        &[0x00, 0x00, 0x00][..],             // trailing garbage after two slots
        &[0x02, 0x02, 0x00][..],             // STATIC append_enter beyond the 0/1 firmware emits
        &[0x01, 0x01, b'a', 0x02, 0x00][..], // OATH append_enter beyond 0/1
    ] {
        let mut op = begin(Request::PassSlots, true);
        let mut response = dump.to_vec();
        response.extend_from_slice(&[0x90, 0]);
        assert_eq!(
            op.advance(&response).unwrap_err().kind,
            ErrorKind::InvalidResponse,
            "dump {dump:?}"
        );
    }
}
#[test]
fn pass_reads_require_pin_on_all_firmware() {
    // INS 43/44 have sat behind the firmware PIN gate since their introduction,
    // so bare reads are rejected at construction without emitting a command.
    for request in [Request::PassSlots, Request::PassConfiguration] {
        assert_eq!(
            operation(&profile(), request, None, Default::default())
                .unwrap_err()
                .kind,
            ErrorKind::SecurityStatusNotSatisfied
        );
    }
    // The authenticated typed read still follows the normal transcript;
    // typed value decoding is covered by pass_slots_typed_read_golden.
    let mut op = begin(Request::PassSlots, true);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x43, 0, 0, 0]);
    op.advance(&[0x00, 0x03, 0x90, 0]).unwrap();
    assert!(matches!(op.result().unwrap().value, Value::PassSlots(_)));
    // An already verified Admin transaction may read without resending VERIFY.
    let mut op = operation_with_access(
        &profile(),
        Request::PassConfiguration,
        Access::Existing,
        Default::default(),
    )
    .unwrap();
    assert_eq!(op.start().unwrap(), Step::Exchange);
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x43, 0, 0, 0]);
    op.advance(&[0x00, 0x00, 0x90, 0]).unwrap();
    assert!(matches!(op.result().unwrap().value, Value::Bytes(_)));
}
#[test]
fn pass_slot_typed_write_golden() {
    let mut op = begin(
        Request::SetPassSlot {
            slot: PassSlotId::Short,
            config: PassSlotConfig::Static {
                password: SecretBytes::new(b"secret".to_vec()),
                append_enter: true,
            },
        },
        true,
    );
    assert_eq!(
        op.command().unwrap().as_bytes(),
        b"\0\x44\x01\0\x09\x02\x06secret\x01"
    );
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.result().unwrap().confirmed_writes, 1);

    let mut op = begin(
        Request::SetPassSlot {
            slot: PassSlotId::Long,
            config: PassSlotConfig::Off,
        },
        true,
    );
    assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x44, 2, 0, 1, 0]);
    op.advance(&[0x90, 0]).unwrap();

    let mut op = begin(
        Request::SetPassSlot {
            slot: PassSlotId::Short,
            config: PassSlotConfig::HmacSha1 {
                key: SecretBytes::new(vec![0xa5; 20]),
            },
        },
        true,
    );
    let mut expected = vec![0, 0x44, 1, 0, 22, 0x03, 0x14];
    expected.extend_from_slice(&[0xa5; 20]);
    assert_eq!(op.command().unwrap().as_bytes(), &expected[..]);
    op.advance(&[0x90, 0]).unwrap();
    assert_eq!(op.result().unwrap().confirmed_writes, 1);
}
#[test]
fn pass_slot_write_rejections_and_redaction() {
    for config in [
        PassSlotConfig::Static {
            password: SecretBytes::new(vec![b'a'; 33]),
            append_enter: false,
        },
        PassSlotConfig::Static {
            password: SecretBytes::new(vec![0x7f]),
            append_enter: false,
        },
        PassSlotConfig::HmacSha1 {
            key: SecretBytes::new(vec![0; 19]),
        },
    ] {
        assert_eq!(
            operation(
                &profile(),
                Request::SetPassSlot {
                    slot: PassSlotId::Long,
                    config,
                },
                Some(pin()),
                Default::default()
            )
            .unwrap_err()
            .kind,
            ErrorKind::InvalidArgument
        );
    }
    let request = Request::SetPassSlot {
        slot: PassSlotId::Short,
        config: PassSlotConfig::Static {
            password: SecretBytes::new(b"s3cret-pass".to_vec()),
            append_enter: true,
        },
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("s3cret-pass"));
}

#[test]
fn compatible_patch_pin_status_transcript() {
    for firmware in ["3.1.1", "3.1.2", "3.1.65535", "4.0.1"] {
        let profile =
            DeviceProfile::from_observations(DeviceObservations::new(firmware.as_bytes().to_vec()))
                .unwrap();
        let mut op = operation(&profile, Request::PinStatus, None, Default::default()).unwrap();
        assert_eq!(op.start().unwrap(), Step::Exchange);
        assert_eq!(
            op.command().unwrap().as_bytes(),
            &[0, 0xa4, 4, 0, 5, 0xf0, 0, 0, 0, 0]
        );
        op.advance(&[0x90, 0]).unwrap();
        assert_eq!(op.command().unwrap().as_bytes(), &[0, 0x20, 0, 0]);
        assert_eq!(op.advance(&[0x63, 0xc3]).unwrap(), Step::Done);
        assert!(matches!(
            op.take_result().unwrap().value,
            Value::PinStatus(PinStatus {
                verified: false,
                retries_remaining: Some(3),
                blocked: false,
            })
        ));
    }
}

#[test]
fn keyboard_map_requires_authorization_and_uses_p2_and_short_chaining() {
    assert_eq!(
        operation(
            &profile(),
            Request::KeyboardLayout,
            None,
            Default::default()
        )
        .unwrap_err()
        .kind,
        ErrorKind::SecurityStatusNotSatisfied
    );
    let mut read = begin(Request::KeyboardKeymap, true);
    assert_eq!(read.command().unwrap().as_bytes(), &[0, 0x46, 0, 1, 0]);
    let mut bytes = [0; 258];
    bytes[255] = 0x55;
    bytes[256] = 0x90;
    read.advance(&bytes).unwrap();
    let Value::KeyboardKeymap(keymap) = read.take_result().unwrap().value else {
        panic!()
    };
    let mut write = begin(
        Request::SetKeyboardKeymap {
            layout_id: 2,
            keymap,
        },
        true,
    );
    let first = write.command().unwrap().as_bytes();
    assert_eq!(&first[..5], &[0x10, 0x45, 0, 2, 255]);
    assert_eq!(first.len(), 260);
    write.advance(&[0x90, 0]).unwrap();
    assert_eq!(
        write.command().unwrap().as_bytes(),
        &[0, 0x45, 0, 2, 1, 0x55]
    );
    assert_eq!(write.advance(&[0x90, 0]).unwrap(), Step::Done);
    assert_eq!(write.take_result().unwrap().confirmed_writes, 1);
}
