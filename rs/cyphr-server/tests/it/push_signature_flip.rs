//! A bad signature is refused at `POST /push` for every coz a bundle
//! carries (commit, key operation, data action), and the refusal stores
//! nothing. Bit flips and swapped signatures are both refused.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;

const T: i64 = 1_700_500_000;

/// Which coz of the bundle a mutation targets.
#[derive(Clone, Copy, Debug)]
enum Target {
    Commit,
    KeyOp,
    Action,
}

const TARGETS: [Target; 3] = [Target::Commit, Target::KeyOp, Target::Action];

fn action_blob(pool: &test_fixtures::Pool) -> Vec<u8> {
    let g = pool.get("golden").expect("golden");
    let mut pay = serde_json::json!({
        "alg": g.alg, "msg": "hello", "now": T + 5,
        "tmb": g.compute_tmb_b64().expect("tmb"),
        "typ": "cyphr.me/comment/create",
    });
    pay.as_object_mut().expect("object").sort_keys();
    let pay = serde_json::to_vec(&pay).expect("pay");
    let prv = Base64UrlUnpadded::decode_vec(g.prv.as_ref().expect("prv")).expect("prv");
    let pubb = Base64UrlUnpadded::decode_vec(&g.pub_key).expect("pub");
    let (sig, _) = coz::sign_json(&pay, &g.alg, &prv, &pubb).expect("sign");
    serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz")
}

/// The second push for the standard principal: a data action as a bundle of
/// its own (a commit has no `actions` member, SPEC 4.6.2), and the commit
/// of a `key/create`.
struct Pair {
    actions: WireBundle,
    commit: WireBundle,
}

async fn bundle(pool: &test_fixtures::Pool) -> Pair {
    let principal = crate::common::genesis_pushed_principal(pool, "golden", "key_a", T).await;
    Pair {
        actions: WireBundle::actions(vec![action_blob(pool)]),
        commit: crate::common::sign_key_create_commit(principal, pool, "golden", "key_b", T + 10)
            .await,
    }
}

fn typ_of(blob: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(blob).expect("coz json");
    v["pay"]["typ"].as_str().unwrap_or_default().to_owned()
}

fn matches(target: Target, blob: &[u8]) -> bool {
    let typ = typ_of(blob);
    match target {
        Target::Commit => typ.ends_with("/commit/create"),
        Target::KeyOp => typ.ends_with("/key/create"),
        Target::Action => !cyphr::parsed_coz::typ::is_transaction(&typ),
    }
}

/// Apply `f` to the signature bytes of the coz `target` names, in the bundle
/// that holds it.
fn with_sig(pair: &Pair, target: Target, f: impl FnOnce(&mut Vec<u8>)) -> WireBundle {
    let mut out = match target {
        Target::Action => pair.actions.clone(),
        Target::Commit | Target::KeyOp => pair.commit.clone(),
    };
    let blob = out
        .actions
        .iter_mut()
        .chain(out.txs.iter_mut().flat_map(|tx| tx.iter_mut()))
        .find(|blob| matches(target, blob))
        .unwrap_or_else(|| panic!("the bundle holds a {target:?} coz"));
    let mut v: serde_json::Value = serde_json::from_slice(blob).expect("coz json");
    let mut sig = Base64UrlUnpadded::decode_vec(v["sig"].as_str().expect("sig")).expect("sig b64");
    f(&mut sig);
    v["sig"] = Base64UrlUnpadded::encode_string(&sig).into();
    *blob = serde_json::to_vec(&v).expect("coz");
    out
}

fn sig_of(b: &Pair, target: Target) -> Vec<u8> {
    let mut sig = Vec::new();
    let _ = with_sig(b, target, |s| sig = s.clone());
    sig
}

async fn server() -> (
    crate::common::multi::Instance,
    cyphr::PrincipalGenesis,
    test_fixtures::Pool,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let server = crate::common::multi::Instance::from_config_file(&config, tmp).await;
    let pool = test_fixtures::Pool::load_default();
    let id = crate::common::golden_principal_id(&pool).await;
    let (status, reply) = server
        .post(
            "/push",
            crate::common::build_genesis_push_body(&pool, &id, T).await,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "genesis: {reply:?}");
    (server, id, pool)
}

async fn stored(
    server: &crate::common::multi::Instance,
    id: &cyphr::PrincipalGenesis,
) -> (String, u64, u64) {
    let tip = server
        .state
        .engine
        .get_tip(id)
        .await
        .expect("tip")
        .expect("held");
    let actions = cyphr_storage::index::Indexer::action_count(server.state.engine.indexer(), id)
        .await
        .expect("action count");
    (tip.commit_id.to_string(), tip.commit_count, actions)
}

/// A refusal for a signature: a 4xx (never a success, never a 5xx) whose
/// body is the signature failure, with the store unchanged.
async fn assert_refused(
    server: &crate::common::multi::Instance,
    id: &cyphr::PrincipalGenesis,
    b: &WireBundle,
    before: &(String, u64, u64),
    what: &str,
) {
    let (status, reply) = server.post("/push", crate::common::push_body(id, b)).await;
    assert!(
        status.is_client_error(),
        "{what}: a bad signature is a client refusal: {status} {reply:?}"
    );
    assert!(
        reply.to_string().to_lowercase().contains("signature"),
        "{what}: the body names the signature failure: {status} {reply:?}"
    );
    assert_eq!(
        &stored(server, id).await,
        before,
        "{what}: nothing was stored"
    );
}

/// Control: the unflipped bundle is accepted (after the same decode and
/// re-encode the mutations go through), so a refusal below is the
/// signature's.
#[tokio::test]
async fn the_unflipped_bundle_is_accepted() {
    let (server, id, pool) = server().await;
    let b = bundle(&pool).await;
    for same in [
        with_sig(&b, Target::Action, |_| {}),
        with_sig(&b, Target::Commit, |_| {}),
    ] {
        let (status, reply) = server
            .post("/push", crate::common::push_body(&id, &same))
            .await;
        assert!(
            status.is_success(),
            "the control bundle is accepted: {status} {reply:?}"
        );
    }
    let (_, commits, actions) = stored(&server, &id).await;
    assert_eq!(
        (commits, actions),
        (2, 1),
        "the action and the commit are stored"
    );
}

/// Claim: flipping one bit of the signature of the commit coz, the key
/// operation coz or the data action coz is refused as a signature failure
/// and stores nothing. Positions: first, last, middle byte, plus seeded.
/// End-to-end: yes. Turns red if any coz's signature goes unchecked at push.
#[tokio::test]
async fn a_flipped_signature_bit_is_refused_for_every_coz() {
    let (server, id, pool) = server().await;
    let b = bundle(&pool).await;
    let before = stored(&server, &id).await;
    // xorshift: a fixed seed keeps a failure reproducible.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for target in TARGETS {
        let len = sig_of(&b, target).len();
        let mut positions = vec![0, len / 2, len - 1];
        positions.extend((0..3).map(|_| (next() % len as u64) as usize));
        for pos in positions {
            let bit = (next() % 8) as u8;
            let flipped = with_sig(&b, target, |s| s[pos] ^= 1 << bit);
            assert_refused(
                &server,
                &id,
                &flipped,
                &before,
                &format!("{target:?} byte {pos} bit {bit}"),
            )
            .await;
        }
    }
}

/// Claim: replacing one coz's signature with another coz's valid signature
/// is refused as a signature failure and stores nothing.
/// End-to-end: yes. Turns red if a signature is not bound to its own coz.
#[tokio::test]
async fn a_signature_swapped_from_another_coz_is_refused() {
    let (server, id, pool) = server().await;
    let b = bundle(&pool).await;
    let before = stored(&server, &id).await;
    for (victim, donor) in [
        (Target::Commit, Target::KeyOp),
        (Target::KeyOp, Target::Action),
        (Target::Action, Target::Commit),
    ] {
        let donated = sig_of(&b, donor);
        let swapped = with_sig(&b, victim, |s| *s = donated);
        assert_refused(
            &server,
            &id,
            &swapped,
            &before,
            &format!("{victim:?} signed with {donor:?}'s"),
        )
        .await;
    }
}
