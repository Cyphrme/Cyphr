//! Third-party key inclusion against a live server's signed tip (forge #19,
//! `docs/specs/proof-portability.md`).
//!
//! A verifier holding only the server's published signing key, a signed tip
//! report, an opening and a key can establish that the key is a leaf of the
//! principal's Key Tree: never the foreign principal itself, never a query
//! against it. The two phases are separate functions:
//!
//! - **prover** (`fixture`): a foreign principal, pushed to a live attestor, and the opening its
//!   owner discloses (`PrincipalState::key_opening`);
//! - **verifier** (`third_party_verify`): takes the tip's claims and signature, the signer's public
//!   key, the key and the opening, and nothing else, so its signature is the audit surface: no
//!   `Principal`, no `AppState`, no engine.
//!
//! The chain replay that authenticates the signing key is covered by
//! `receipts.rs`'s offline verification; here the verifier is handed the
//! key it would have derived.
//!
//! Red until `verify_key_inclusion` and `key_opening` are implemented: the
//! honest path is asserted in every test.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::state::TaggedDigest;
use cyphr::{Key, KeyOpening, MultihashDigest, PrincipalRoot, verify_key_inclusion};
use cyphr_server::build_router;

mod common;

use common::{
    attestor_server, build_genesis_push_body, genesis_pushed_principal, get_json,
    golden_principal_id, post_json,
};

const NOW: i64 = 1_700_100_000;

struct Fixture {
    key: Key,
    stranger: Key,
    opening: KeyOpening,
    tip_pay: serde_json::Value,
    tip_sig: Vec<u8>,
    signer_alg: String,
    signer_pub: Vec<u8>,
}

async fn fixture() -> Fixture {
    let (state, identity, _dir) = attestor_server().await;
    let app = build_router(state);
    let pool = test_fixtures::Pool::load_default();
    let id = golden_principal_id(&pool).await;

    let (status, body) = post_json(
        app.clone(),
        "/push",
        build_genesis_push_body(&pool, &id, NOW).await,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "push: {body:?}");

    // Prover: the owner discloses an opening of one of its keys.
    let mut owner = genesis_pushed_principal(&pool, "golden", "key_a", NOW).await;
    let key = pool.get("key_a").expect("key_a").key().expect("key");
    let key_pr = owner.pr().0.algorithms().next().expect("a family");
    let opening = owner.key_opening(key.tmb(), key_pr).await.expect("opening");

    let (status, tip) = get_json(app, &format!("/tip?pg={id}")).await;
    assert_eq!(status, StatusCode::OK, "{tip:?}");
    assert_eq!(
        tip["statement"]["kind"],
        serde_json::json!("signed"),
        "{tip:?}"
    );
    let coz = &tip["statement"]["coz"];
    Fixture {
        key,
        stranger: pool.get("alice").expect("alice").key().expect("key"),
        opening,
        tip_pay: coz["pay"].clone(),
        tip_sig: Base64UrlUnpadded::decode_vec(coz["sig"].as_str().expect("sig")).expect("sig b64"),
        signer_alg: identity.alg().name().to_string(),
        signer_pub: identity.pub_key().to_vec(),
    }
}

/// The verifier: its whole input is below.
fn third_party_verify(
    key: &Key,
    opening: &KeyOpening,
    tip_pay: &serde_json::Value,
    tip_sig: &[u8],
    signer_alg: &str,
    signer_pub: &[u8],
) -> bool {
    let Ok(pay) = serde_json::to_vec(tip_pay) else {
        return false;
    };
    if coz::verify_json(&pay, tip_sig, signer_alg, signer_pub) != Some(true) {
        return false;
    }
    let Some(Ok(pr)) = tip_pay["roots"]["pr"]
        .as_str()
        .map(str::parse::<TaggedDigest>)
    else {
        return false;
    };
    let Ok(pr) = MultihashDigest::from_single(pr.alg(), pr.as_bytes()) else {
        return false;
    };
    verify_key_inclusion(key, &PrincipalRoot(pr), opening).is_ok()
}

fn verdict(f: &Fixture, key: &Key, opening: &KeyOpening) -> bool {
    third_party_verify(
        key,
        opening,
        &f.tip_pay,
        &f.tip_sig,
        &f.signer_alg,
        &f.signer_pub,
    )
}

/// A verifier holding the signed tip, the key and its opening establishes
/// key inclusion, and a key that was never in the principal does not
/// establish it under the same opening.
#[tokio::test]
async fn third_party_verifies_key_inclusion_from_tip_alone() {
    let f = fixture().await;
    assert!(verdict(&f, &f.key, &f.opening), "the owner's key verifies");
    assert!(
        !verdict(&f, &f.stranger, &f.opening),
        "a never-held key does not"
    );
}

/// Property: any one digest changed in the opening, at the Key Tree or
/// above it, is refused, though the key, the tip and the signature are all
/// genuine.
#[tokio::test]
async fn third_party_rejects_a_changed_digest_in_the_opening() {
    let f = fixture().await;
    assert!(verdict(&f, &f.key, &f.opening), "baseline");

    let mut leaf = f.opening.clone();
    leaf.kt[0][0][0] ^= 0xFF;
    assert!(!verdict(&f, &f.key, &leaf), "a changed Key Tree digest");
    let mut above = f.opening.clone();
    above.at[0][0] ^= 0xFF;
    assert!(!verdict(&f, &f.key, &above), "a changed Auth Tree digest");
}
