//! A signed statement is accepted only if its `pay.tmb` names the key that
//! verifies it. The one signature rule is `cyphr::parsed_coz::verify_signed`,
//! which checks `pay.alg` and `pay.tmb` against the key before the
//! signature; the network library's own verifiers check the algorithm and
//! the signature alone, so a statement can name one key and be signed by
//! another.
//!
//! The signature check has one owner: `verify_json(` outside `parsed_coz.rs`
//! does not appear in `cyphr-net`.

mod common;

use common::{Kp, sign_as, subject};
use cyphr_net::transport::{BindStatement, Role, assemble_statement, statement_pay};
use cyphr_net::{
    HELD_REPORT_TYP, PatchFailure, PeerKey, verify_authenticated_envelope, verify_held_envelope,
};
use serde_json::{Value, json};

fn peer_key(k: &Kp) -> PeerKey {
    PeerKey {
        alg: coz::Alg::from_str(&k.alg).expect("a known algorithm"),
        pub_key: k.pubb.clone(),
    }
}

/// A responder statement signed by `signer` whose pay names `named` as the
/// signing key.
fn bind_statement(signer: &Kp, named: &Kp) -> BindStatement {
    let pay = statement_pay(
        signer.alg.as_str(),
        &named.tmb,
        &signer.pg(),
        Role::Responder,
        &[7; 32],
        1_700_000_000,
    )
    .expect("pay");
    let (sig, _) =
        test_fixtures::sign_unchecked(signer.alg.as_str(), signer.prv(), &pay).expect("sign");
    let bytes = assemble_statement(&pay, &sig, None).expect("assemble");
    BindStatement::parse(&bytes).expect("a well-formed statement")
}

fn core_key(k: &Kp) -> cyphr::Key {
    k.key().with_first_seen(1_700_000_000)
}

/// Claim: a transport statement verifies under a key only when its `tmb`
/// is that key's. The control (named and signing key agree) verifies.
///
/// Turns red if a statement that names another key's thumbprint verifies
/// under the signer's key.
#[test]
fn a_binding_statement_must_name_the_key_that_signed_it() {
    let (signer, other) = (Kp::generate(), Kp::generate());
    bind_statement(&signer, &signer)
        .verify(&core_key(&signer))
        .expect("control: honest statement verifies");
    assert!(
        bind_statement(&signer, &other)
            .verify(&core_key(&signer))
            .is_err(),
        "a statement naming key B signed by key A must not verify under A"
    );
}

fn signed_report(signer: &Kp, named: &Kp, typ: &str) -> Value {
    let (pg, _) = subject();
    let pay = json!({
        "alg": signer.alg.as_str(),
        "now": 1_700_000_500,
        "tmb": named.tmb.to_b64(),
        "typ": typ,
        "pg": pg.to_string(),
        "fork_point": { "height": 3, "pre": common::digest(1) },
        "heads": [
            { "commit_id": common::digest(8), "sequence": 4, "held_since": 1_700_000_100 },
            { "commit_id": common::digest(9), "sequence": 4, "held_since": null },
        ],
    });
    json!({
        "v": 1,
        "payload": {},
        "statement": { "kind": "signed", "coz": sign_as(signer, pay) },
    })
}

/// Claim: a signed held report is accepted from a peer key only if the
/// report's `tmb` is that key's. The control passes, so a refusal is the
/// binding and not the report's shape.
///
/// Turns red if a report that names another key's thumbprint is accepted
/// under the signer's key.
#[test]
fn a_held_report_must_name_the_key_that_signed_it() {
    let (signer, other) = (Kp::generate(), Kp::generate());
    let (pg, _) = subject();

    let honest = signed_report(&signer, &signer, HELD_REPORT_TYP);
    verify_held_envelope(&honest, &peer_key(&signer), &pg).expect("control: held report verifies");
    let forged = signed_report(&signer, &other, HELD_REPORT_TYP);
    assert_eq!(
        verify_held_envelope(&forged, &peer_key(&signer), &pg).unwrap_err(),
        PatchFailure::EnvelopeUnsignedOrMisSigned,
        "a held report naming key B signed by key A is refused under A"
    );
}

/// Claim: the same for a signed tip report.
///
/// Turns red if a tip report that names another key's thumbprint is
/// accepted under the signer's key.
#[test]
fn a_tip_report_must_name_the_key_that_signed_it() {
    let (signer, other) = (Kp::generate(), Kp::generate());
    let (pg, _) = subject();
    let tip = common::tip_envelope(&signer);
    verify_authenticated_envelope(&tip, &peer_key(&signer), &pg)
        .expect("control: tip report verifies");
    let mut forged_tip = tip;
    let coz = &mut forged_tip["statement"]["coz"];
    let mut pay = coz["pay"].clone();
    pay["tmb"] = other.tmb.to_b64().into();
    *coz = sign_as(&signer, pay);
    assert_eq!(
        verify_authenticated_envelope(&forged_tip, &peer_key(&signer), &pg).unwrap_err(),
        PatchFailure::EnvelopeUnsignedOrMisSigned,
        "a tip report naming key B signed by key A is refused under A"
    );
}
