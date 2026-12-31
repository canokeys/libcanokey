#[allow(dead_code)]
mod support;
use canokey_piv::*;
use canokey_protocol::{ErrorKind, SecretReference, Step};
use support::*;
#[test]
fn legacy_form_is_explicit_and_selected_commands_never_reselect() {
    assert!(Pin::from_bytes(b"1").is_err());
    assert!(Pin::from_legacy_bytes(b"").is_err());
    assert!(Puk::from_legacy_bytes(b"123456789").is_err());
    let profile = profile("3.1.0");
    let context = (profile).clone();
    let mut verify = credential(
        &context,
        CredentialAction::VerifyPin(Pin::from_legacy_bytes(b"1").unwrap()),
        false,
        Default::default(),
    )
    .unwrap();
    let mut change = credential(
        &context,
        CredentialAction::ChangePin {
            old: Pin::from_legacy_bytes(b"1").unwrap(),
            new: Pin::from_legacy_bytes(&[0xff]).unwrap(),
        },
        false,
        Default::default(),
    )
    .unwrap();
    let mut logout = credential(
        &context,
        CredentialAction::Logout,
        false,
        Default::default(),
    )
    .unwrap();
    let mut unblock = credential(
        &context,
        CredentialAction::UnblockPin {
            puk: Puk::from_bytes(b"12345678").unwrap(),
            new_pin: Pin::from_bytes(b"123456").unwrap(),
        },
        false,
        Default::default(),
    )
    .unwrap();
    drop(context);
    drop(profile);
    verify.start().unwrap();
    assert_eq!(
        verify.command().unwrap().as_bytes(),
        hex("002000800831ffffffffffffff")
    );
    let error = verify.advance(&hex("63c2")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::AuthenticationFailed);
    assert_eq!(error.reference, Some(SecretReference::Pin));
    assert_eq!(error.retries_remaining, Some(2));
    assert!(verify.command().is_err());
    change.start().unwrap();
    assert_eq!(
        change.command().unwrap().as_bytes(),
        hex("002400801031ffffffffffffffffffffffffffffff")
    );
    assert_eq!(change.advance(&hex("9000")).unwrap(), Step::Done);
    logout.start().unwrap();
    assert_eq!(logout.command().unwrap().as_bytes(), hex("0020ff8000"));
    assert_eq!(logout.advance(&hex("9000")).unwrap(), Step::Done);
    unblock.start().unwrap();
    assert_eq!(
        unblock.command().unwrap().as_bytes(),
        hex("002c0080103132333435363738313233343536ffff")
    );
    let error = unblock.advance(&hex("63c1")).unwrap_err();
    assert_eq!(error.reference, Some(SecretReference::Puk));
    assert_eq!(error.retries_remaining, Some(1));
    assert!(unblock.command().is_err());
}
#[test]
fn legacy_le_and_puk_reference_are_preserved() {
    let context = (profile("1.3")).clone();
    let mut operation = credential(
        &context,
        CredentialAction::ChangePuk {
            old: Puk::from_legacy_bytes(b"1").unwrap(),
            new: Puk::from_legacy_bytes(b"2").unwrap(),
        },
        false,
        Default::default(),
    )
    .unwrap();
    operation.start().unwrap();
    assert_eq!(
        operation.command().unwrap().as_bytes(),
        hex("002400811031ffffffffffffff32ffffffffffffff00")
    );
    let error = operation.advance(&hex("6983")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::PinBlocked);
    assert_eq!(error.reference, Some(SecretReference::Puk));
}

#[test]
fn credential_acknowledgements_are_empty_and_terminal() {
    let context = (profile("3.1.0")).clone();
    let mut operation = credential(
        &context,
        CredentialAction::VerifyPin(Pin::from_bytes(b"123456").unwrap()),
        false,
        Default::default(),
    )
    .unwrap();
    operation.start().unwrap();
    let error = operation.advance(&hex("019000")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidResponse);
    assert!(operation.result().is_err() && operation.command().is_err());
}

#[test]
fn bootstrap_selection_needs_no_fabricated_profile() {
    let mut operation = select_application(Default::default()).unwrap();
    operation.start().unwrap();
    assert_eq!(
        operation.command().unwrap().as_bytes(),
        hex("00a4040005a00000030800")
    );
    let error = operation.advance(&hex("6a82")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::UnsupportedDevice);
    assert_eq!(error.phase, canokey_protocol::Phase::Select);
    assert!(operation.command().is_err());
}

#[test]
fn occupied_unknown_keys_never_become_empty_slots() {
    let context = (profile("3.1.0")).clone();
    for (response, expected) in [
        (hex("6a88"), None),
        (hex("6a82"), None),
        (hex("0101ff9000"), Some(ErrorKind::ConditionsNotSatisfied)),
        (hex("9000"), Some(ErrorKind::ConditionsNotSatisfied)),
        (hex("016a88"), Some(ErrorKind::InvalidResponse)),
        (hex("6d00"), Some(ErrorKind::UnsupportedFeature)),
    ] {
        let mut operation = require_empty_key_slot(
            &context,
            Slot::Signature,
            Access::Existing,
            Default::default(),
        )
        .unwrap();
        operation.start().unwrap();
        assert_eq!(operation.command().unwrap().as_bytes(), hex("00f7009c00"));
        match expected {
            None => assert_eq!(operation.advance(&response).unwrap(), Step::Done),
            Some(kind) => assert_eq!(operation.advance(&response).unwrap_err().kind, kind),
        }
    }
}

#[test]
fn firmware_4_0_checks_pin_fields_before_any_authentication() {
    let p = profile_4_0();
    let valid = Pin::from_bytes(b"123456").unwrap();
    let invalid = Pin::from_bytes(b"12345a").unwrap();
    let puk = Puk::from_bytes(&[0xff, 0, 1, 2, 3, 4, 5, 0xff]).unwrap();
    let opts = Default::default();
    for malformed in [b"12345".as_slice(), b"123456\xff7", b"12345a"] {
        let pin = Pin::from_legacy_bytes(malformed).unwrap();
        assert_eq!(
            verify_pin(&p, pin, opts).unwrap_err().kind,
            ErrorKind::InvalidPin
        );
    }
    assert_eq!(
        change_pin(&p, invalid.clone(), valid.clone(), opts)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidPin
    );
    assert_eq!(
        change_pin(&p, valid.clone(), invalid.clone(), opts)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidPin
    );
    assert_eq!(
        unblock_pin(&p, puk.clone(), invalid.clone(), opts)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidPin
    );
    assert_eq!(
        batch(&p, vec![BatchRequest::VerifyPin(invalid.clone())], opts)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidPin
    );
    assert_eq!(
        read_certificate(&p, Slot::Signature, Access::Pin(invalid), opts)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidPin
    );

    let mut op = unblock_pin(&p, puk, valid, opts).unwrap();
    selected(&mut op);
    assert_eq!(
        op.command().unwrap().as_bytes(),
        hex("002c008010ff000102030405ff313233343536ffff")
    );
    let err = op.advance(&hex("63c0")).unwrap_err();
    assert_eq!(
        (err.kind, err.reference, err.retries_remaining),
        (
            ErrorKind::AuthenticationFailed,
            Some(SecretReference::Puk),
            Some(0)
        )
    );
    assert!(op.command().is_err());
}

#[test]
fn exhausted_pin_query_is_blocked_but_last_submission_is_a_mismatch() {
    let p = profile_4_0();
    for (status, kind, retries) in [
        ("63c0", ErrorKind::AuthenticationFailed, Some(0)),
        ("6983", ErrorKind::PinBlocked, None),
    ] {
        let mut op = verify_pin(
            &p,
            Pin::from_legacy_bytes(b"123456\xff\xff").unwrap(),
            Default::default(),
        )
        .unwrap();
        selected(&mut op);
        let error = op.advance(&hex(status)).unwrap_err();
        assert_eq!((error.kind, error.retries_remaining), (kind, retries));
    }
    let mut query = get_pin_status(&p, Default::default()).unwrap();
    selected(&mut query);
    let mut existing = get_pin_status_selected(Default::default()).unwrap();
    existing.start().unwrap();
    for mut op in [query, existing] {
        assert_eq!(op.advance(&hex("63c0")).unwrap(), Step::Done);
        let state = op.take_result().unwrap();
        assert!(state.blocked);
        assert_eq!(state.retries_remaining, Some(0));
    }
}

#[test]
fn firmware_4_0_caps_only_pin_retries_at_ten() {
    let reset =
        |p, pin, puk| reset_pin_puk_retries(p, pin, puk, Access::Existing, Default::default());
    let p = profile_4_0();
    let mut op = reset(&p, 10, 15).unwrap();
    op.start().unwrap();
    assert_eq!(op.command().unwrap().as_bytes(), hex("00fa0a0f"));
    assert_eq!(
        reset(&p, 11, 15).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );
    assert!(reset(&profile("3.1.0"), 15, 15).is_ok());
}
