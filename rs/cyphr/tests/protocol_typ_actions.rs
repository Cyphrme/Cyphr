//! A data action whose `typ` is in the protocol namespace
//! (`<authority>/cyphr/...`, SPEC 7.3) but is not a core transaction and not
//! one of the witness registrations SPEC 13.5.1 defines as data actions is
//! refused, never recorded: the authority enforces the protocol, so an
//! unlisted protocol typ names a protocol act this core does not implement,
//! and recording it as an opaque action would guess at what it means.
//!
//! Both entry points are held to it: the single-action path
//! (`Principal::verify_and_record_action`) and bundle replay
//! (`replay::replay_bundle` over `WireBundle::actions`). Generic data
//! actions in the `<authority>/<noun>/<verb>` form stay accepted, so a
//! decoder that refuses every action cannot pass.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::parsed_coz::typ::is_transaction;
use cyphr::replay::{WireBundle, replay_bundle};
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, Principal};
use proptest::prelude::*;
use serde_json::json;

const T: i64 = 1_700_000_000;

/// The witness registrations of SPEC 13.5.1, accepted data actions.
const WITNESS: [&str; 2] = [
    "cyphr/witness/register/create",
    "cyphr/witness/register/delete",
];

struct K {
    kp: coz::KeyPair,
    tmb: coz::Thumbprint,
}

fn k() -> K {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint");
    K { kp, tmb }
}

fn key_of(k: &K) -> Key {
    Key::new(
        k.kp.alg.name().to_string(),
        k.tmb.clone(),
        k.kp.pub_bytes.clone(),
    )
    .expect("key binds its tmb")
}

/// A principal whose genesis, signed by a fresh key, is committed.
async fn principal() -> (Principal, K) {
    let g = k();
    let mut p = Principal::implicit(key_of(&g)).await.expect("implicit");
    let signer = SoftwareSigner::new(g.kp.alg.name(), &g.kp.prv_bytes, &g.kp.pub_bytes, &g.tmb);
    p.commit_genesis(&signer, &[], T, "cyphr.me")
        .await
        .expect("genesis commit");
    (p, g)
}

/// Observable principal state: a refused action must leave all of it
/// untouched.
fn snapshot(p: &Principal) -> (cyphr::PrincipalRoot, usize, usize, usize) {
    (
        p.pr().clone(),
        p.active_key_count(),
        p.action_count(),
        p.commits().count(),
    )
}

/// A validly signed action of `typ` by `g`: its pay, signature, czd.
fn signed(g: &K, typ: &str) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let mut pay = json!({"alg": g.kp.alg.name(), "now": T + 10,
        "tmb": Base64UrlUnpadded::encode_string(g.tmb.as_bytes()), "typ": typ});
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay bytes");
    let alg = g.kp.alg.name();
    let (sig, cad) = coz::sign_json(&v, alg, &g.kp.prv_bytes, &g.kp.pub_bytes).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    (v, sig, czd)
}

/// The verdict of the single-action path on a signed action of `typ`, and
/// whether the principal's state moved.
async fn by_action(typ: &str) -> (Result<(), Error>, bool) {
    let (mut p, g) = principal().await;
    let before = snapshot(&p);
    let (pay, sig, czd) = signed(&g, typ);
    let got = p
        .verify_and_record_action(&pay, &sig, czd)
        .await
        .map(|_| ());
    (got, snapshot(&p) != before)
}

/// The same through bundle replay.
async fn by_bundle(typ: &str) -> (Result<(), Error>, bool) {
    let (mut p, g) = principal().await;
    let before = snapshot(&p);
    let (pay, sig, _) = signed(&g, typ);
    let blob = serde_json::to_vec(&json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("blob");
    let bundle = WireBundle::actions(vec![blob]).decode().expect("decode");
    let got = replay_bundle(&mut p, &bundle)
        .await
        .map(|_| ())
        .map_err(|e| e.source);
    (got, snapshot(&p) != before)
}

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// Every `typ` this file offers as a protocol-namespace data action: three
/// authority forms (the empty one is the bare `cyphr/...`, SPEC 7.3) over a
/// fixed list of acts the core does not implement and generated ones, less
/// every core transaction and the witness pair.
fn protocol_typs() -> impl Strategy<Value = String> {
    let act = prop_oneof![
        Just("rule/create".to_string()),
        Just("timelock/create".to_string()),
        Just("weights/create".to_string()),
        Just("principal/fork/create".to_string()),
        Just("key/upsert".to_string()),
        "[a-z]{1,6}(/[a-z]{1,6}){0,2}",
    ];
    (prop_oneof![Just("cyphr.me"), Just("a.b"), Just("")], act)
        .prop_map(|(auth, act)| {
            if auth.is_empty() {
                format!("cyphr/{act}")
            } else {
                format!("{auth}/cyphr/{act}")
            }
        })
        .prop_filter("a core transaction or a witness registration", |t| {
            !is_transaction(t)
                && !WITNESS
                    .iter()
                    .any(|w| t == w || t.ends_with(&format!("/{w}")))
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Catches: an action path that records any signed action whose `typ`
    /// is not a core transaction, so an unimplemented protocol act
    /// (`<auth>/cyphr/rule/create`, ...) lands in the Data Tree as though
    /// it were opaque data. Refused with `MalformedPayload` and no state
    /// change, on both entry points. End to end.
    #[test]
    #[ignore = "RED(unlisted-protocol-typ-refused): verify_and_record_action and bundle replay record an action of any non-transaction typ, protocol namespace included"]
    fn an_unlisted_protocol_typ_is_not_a_data_action(typ in protocol_typs()) {
        let (a, a_moved) = run(by_action(&typ));
        prop_assert!(matches!(a, Err(Error::MalformedPayload)), "action {}: {:?}", typ, a);
        prop_assert!(!a_moved, "action {} moved the state", typ);
        let (b, b_moved) = run(by_bundle(&typ));
        prop_assert!(matches!(b, Err(Error::MalformedPayload)), "bundle {}: {:?}", typ, b);
        prop_assert!(!b_moved, "bundle {} moved the state", typ);
    }
}

/// Catches: a refusal wide enough to take generic actions or the SPEC
/// 13.5.1 witness registrations with it. Without this the property above
/// would pass for a decoder that refuses every action. A multi-unit
/// authority (`x/cyphr.me/cyphr/...`) has the first unit `x`, so it is no
/// protocol typ.
#[test]
fn generic_actions_and_witness_registrations_stay_accepted() {
    let typs = [
        "cyphr.me/comment/create",
        "cyphr.me/data/x",
        "cyphr.me/cyphr/witness/register/create",
        "cyphr.me/cyphr/witness/register/delete",
        "cyphr/witness/register/create",
        "cyphr/witness/register/delete",
        "x/cyphr.me/cyphr/rule/create",
    ];
    for typ in typs {
        let (a, a_moved) = run(by_action(typ));
        assert!(a.is_ok(), "action {typ}: {a:?}");
        assert!(a_moved, "action {typ} was not recorded");
        let (b, b_moved) = run(by_bundle(typ));
        assert!(b.is_ok(), "bundle {typ}: {b:?}");
        assert!(b_moved, "bundle {typ} was not recorded");
    }
}
