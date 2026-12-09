//! Builders and probes shared by the branch tests.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::StateDigest;
use cyphr_server::build_router;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{envelope_payload, get_json, keyless_server, post_json};

/// The engine's `note_revoke` fed the JSON envelope these tests
/// build, parsed by the core's own reader first, as a route does.
pub(crate) trait RecordJson {
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), cyphr_storage::engine::EngineError>;
}

pub(crate) const NOW: i64 = 1_700_100_000;

/// `signer` creates `new` at `now` and finalizes the commit. Distinct
/// `new`/`now` give distinct commits at one position.
pub(crate) async fn create_key(p: &mut cyphr::Principal, signer: &Kp, new: &Kp, now: i64) {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": new.tmb.to_b64(), "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"
    }))
    .expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(new.key()))
        .expect("apply");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
}

/// A principal over the genesis `keys` (the first signs) with its genesis
/// commit (SPEC 5.1) made at `now`, and its id: the PG, the principal
/// state over those keys.
pub(crate) async fn genesis(keys: &[&Kp], now: i64) -> (cyphr::Principal, cyphr::PrincipalGenesis) {
    let mut p = cyphr::Principal::implicit(keys[0].key())
        .await
        .expect("genesis");
    let others: Vec<cyphr::Key> = keys[1..].iter().map(|k| k.key()).collect();
    let blobs: Vec<Vec<u8>> = p
        .commit_genesis(&keys[0].signer(), &others, now, "cyphr.me")
        .await
        .expect("genesis commit")
        .iter()
        .map(|c| serde_json::to_vec(c).expect("coz"))
        .collect();
    let id = test_fixtures::bundle::genesis_id(&common::bundle_of(&blobs)).expect("PG");
    (p, id)
}

/// Push body for line `i` of `p`'s export under `id`, in the wire form
/// (SPEC 4.6.2): its keys travel in the bundle's `keys`, so commit 0 (the
/// genesis) reads from its record alone.
pub(crate) fn wire(p: &cyphr::Principal, i: usize, id: &cyphr::PrincipalGenesis) -> String {
    let entries = cyphr_storage::export_commits(p).expect("export");
    common::push_body(id, &entries[i].bundle())
}

pub(crate) fn enc(id: &(impl ToString + ?Sized)) -> String {
    id.to_string().replace(':', "%3A")
}

pub(crate) async fn tip_payload(
    app: axum::Router,
    id: &cyphr::PrincipalGenesis,
) -> serde_json::Value {
    let (status, body) = get_json(app, &format!("/tip?pg={}", enc(id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let mut payload = envelope_payload(&body).clone();
    // `now` is the response's own clock, not principal state.
    payload.as_object_mut().expect("tip object").remove("now");
    payload
}

/// The commit ids `/tip` names as tied heads while the principal is in
/// Error; panics on any other answer, which would name a single tip.
pub(crate) fn error_heads(payload: &serde_json::Value) -> Vec<String> {
    assert_eq!(
        payload["state"], "error",
        "not an Error answer: {payload:?}"
    );
    payload["heads"]
        .as_array()
        .expect("heads")
        .iter()
        .map(|h| h["commit_id"].as_str().expect("commit_id").to_owned())
        .collect()
}

/// One principal with a PG, three PG hash variants (ES256, ES384, Ed25519
/// genesis keys), and a fork at its last position: two rival commits that
/// both verify at the same `pre`.
pub(crate) struct Forked {
    pub(crate) id: cyphr::PrincipalGenesis,
    /// The shared prefix, pushed first.
    pub(crate) shared: cyphr::Principal,
    /// The commit that is pushed first at the fork position, and its rival.
    pub(crate) canonical: cyphr::Principal,
    pub(crate) rival: cyphr::Principal,
    /// Every labelled spelling the PG answers to, the id among them.
    pub(crate) spellings: Vec<cyphr::PrincipalGenesis>,
}

pub(crate) async fn forked() -> Forked {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let (shared, id) = genesis(
        &[
            &g,
            &Kp::of(&pool, "diana_es384"),
            &Kp::of(&pool, "eve_ed25519"),
        ],
        NOW + 2,
    )
    .await;

    let mut spellings = vec![id.clone()];
    let mh = shared.pg().expect("PG established").as_multihash();
    for alg in mh.algorithms() {
        let tagged = mh.tagged(alg).expect("variant").to_string();
        spellings.push(tagged.parse().expect("a labelled variant is a PG"));
    }

    let mut canonical = shared.fork().await.expect("fork");
    create_key(&mut canonical, &g, &Kp::of(&pool, "key_a"), NOW + 3).await;
    let mut rival = shared.fork().await.expect("fork");
    create_key(&mut rival, &g, &Kp::of(&pool, "key_b"), NOW + 4).await;
    Forked {
        id,
        shared,
        canonical,
        rival,
        spellings,
    }
}

pub(crate) async fn branches(
    app: axum::Router,
    id: &cyphr::PrincipalGenesis,
) -> (StatusCode, serde_json::Value) {
    let (status, body) = get_json(app, &format!("/branches?pg={}", enc(id))).await;
    let payload = if status == StatusCode::OK {
        envelope_payload(&body).clone()
    } else {
        body
    };
    (status, payload)
}

/// `golden` signs `fields` plus its own `alg` and `tmb`: (pay, sig, czd).
pub(crate) fn golden_signs(
    pool: &test_fixtures::Pool,
    mut fields: serde_json::Value,
) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let g = Kp::of(pool, "golden");
    fields["alg"] = g.alg.clone().into();
    fields["tmb"] = g.tmb.to_b64().into();
    if let Some(obj) = fields.as_object_mut() {
        obj.sort_keys();
    }
    let pay = serde_json::to_vec(&fields).expect("pay");
    let prv = g.prv();
    let (sig, cad) = test_fixtures::sign_unchecked(&g.alg, prv, &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &g.alg).expect("czd");
    (pay, sig, czd)
}

/// `/branches` entries as (sequence, canonical, tip).
pub(crate) async fn heads(
    app: &axum::Router,
    id: &cyphr::PrincipalGenesis,
) -> Vec<(u64, bool, String)> {
    let (status, payload) = branches(app.clone(), id).await;
    assert_eq!(status, StatusCode::OK, "{payload:?}");
    payload["branches"]
        .as_array()
        .expect("branches array")
        .iter()
        .map(|b| {
            (
                b["sequence"].as_u64().expect("sequence"),
                b["canonical"] == true,
                b["tip"].as_str().expect("tip").to_string(),
            )
        })
        .collect()
}

/// A restarted server over `dir`, its index rebuilt from the blobs.
pub(crate) async fn reopen(
    dir: &std::path::Path,
) -> (axum::Router, std::sync::Arc<cyphr_server::AppState>) {
    let state = std::sync::Arc::new(
        common::app_state(cyphr_server::config::ServerConfig {
            data_dir: dir.to_path_buf(),
            ..Default::default()
        })
        .expect("reopen"),
    );
    state
        .engine
        .rebuild_index_from_scratch()
        .await
        .expect("rebuild");
    (build_router(state.clone()), state)
}

// ========================================================================
// ERR1: Error is entered on any unresolved fork, refuses what does not
// resolve it, and is left only by protocol (SPEC 15.5, 15.7.1, 15.8).
// ========================================================================
/// A refusal while the principal is in Error (SPEC 15.5: "No new
/// transactions or actions are processed until resolved").
pub(crate) const ERRORED: StatusCode = StatusCode::LOCKED;

/// A theft: genesis keys `golden`, `diana_es384`, `eve_ed25519`; the owner
/// (`golden`) signs A and D, the thief (`eve`) signs the rival B and its
/// extension C. A at NOW+3, B at NOW+4; of C and D, the one the thief
/// (`thief_first`) or the owner pushes first is at NOW+5, the other at
/// NOW+6 (a later push dated earlier than the tip is TIMESTAMP_PAST).
pub(crate) struct Theft {
    pub(crate) id: cyphr::PrincipalGenesis,
    pub(crate) n: usize,
    pub(crate) shared: cyphr::Principal,
    pub(crate) a: cyphr::Principal,
    pub(crate) b: cyphr::Principal,
    pub(crate) c: cyphr::Principal,
    pub(crate) d: cyphr::Principal,
    /// C's `now`.
    pub(crate) c_now: i64,
}

pub(crate) async fn theft(thief_first: bool) -> Theft {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let mut a = shared.fork().await.expect("fork");
    create_key(&mut a, &g, &Kp::of(&pool, "key_a"), NOW + 3).await;
    let mut b = shared.fork().await.expect("fork");
    create_key(&mut b, &e, &Kp::of(&pool, "key_b"), NOW + 4).await;
    let (c_now, d_now) = if thief_first {
        (NOW + 5, NOW + 6)
    } else {
        (NOW + 6, NOW + 5)
    };
    let mut c = b.fork().await.expect("fork");
    create_key(&mut c, &e, &Kp::of(&pool, "carol"), c_now).await;
    let mut d = a.fork().await.expect("fork");
    create_key(&mut d, &g, &Kp::of(&pool, "bob"), d_now).await;
    Theft {
        id,
        n,
        shared,
        a,
        b,
        c,
        d,
        c_now,
    }
}

/// Push `p`'s commit at `i` and return the status.
pub(crate) async fn push(
    app: &axum::Router,
    p: &cyphr::Principal,
    i: usize,
    id: &cyphr::PrincipalGenesis,
) -> StatusCode {
    post_json(app.clone(), "/push", wire(p, i, id)).await.0
}

/// A server holding `t`'s shared prefix and A.
pub(crate) async fn theft_server(
    t: &Theft,
) -> (
    axum::Router,
    std::sync::Arc<cyphr_server::AppState>,
    tempfile::TempDir,
) {
    let (state, dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..t.n {
        assert_eq!(
            push(&app, &t.shared, i, &t.id).await,
            StatusCode::CREATED,
            "shared {i}"
        );
    }
    assert_eq!(push(&app, &t.a, t.n, &t.id).await, StatusCode::CREATED, "A");
    (app, state, dir)
}

/// `eve` self-revokes (SPEC 6.4), dated `now` and received by this node
/// at `now`: the engine's cutoff for `eve` is that receipt time, as if the
/// server's clock read `now` when the revoke arrived.
pub(crate) async fn revoke_eve(state: &cyphr_server::AppState, now: i64) {
    let pool = test_fixtures::Pool::load_default();
    let e = Kp::of(&pool, "eve_ed25519");
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": e.alg, "now": now, "rvk": 1, "tmb": e.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&e.alg, e.prv(), &pay).expect("sign");
    let envelope = serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": e.alg, "pub": Base64UrlUnpadded::encode_string(&e.pubb)}],
    });
    state
        .engine
        .record_revoke_json(&envelope, now)
        .await
        .expect("the engine keeps the revoke");
}

pub(crate) async fn errored(state: &cyphr_server::AppState, id: &cyphr::PrincipalGenesis) -> bool {
    state.engine.is_errored(id).await.expect("verdict")
}

/// The state both arrival orders reach: A, B, then `first` resolves the
/// plain fork and `second` extends the other branch, so both are extended.
pub(crate) async fn both_extended(
    t: &Theft,
    thief_first: bool,
) -> (
    axum::Router,
    std::sync::Arc<cyphr_server::AppState>,
    tempfile::TempDir,
) {
    // The fixture dates the first resolution earlier.
    debug_assert_eq!(thief_first, t.c_now == NOW + 5);
    let (app, state, dir) = theft_server(t).await;
    assert_eq!(
        push(&app, &t.b, t.n, &t.id).await,
        StatusCode::CONFLICT,
        "B"
    );
    let (first, second) = if thief_first {
        (&t.c, &t.d)
    } else {
        (&t.d, &t.c)
    };
    assert_eq!(
        push(&app, first, t.n + 1, &t.id).await,
        StatusCode::CREATED,
        "resolution"
    );
    assert_eq!(
        push(&app, second, t.n + 1, &t.id).await,
        StatusCode::CONFLICT,
        "the other branch's extension is retained"
    );
    assert!(
        errored(&state, &t.id).await,
        "both branches extended: Error"
    );
    (app, state, dir)
}

// ========================================================================
// ERR1 attack review (at 180a221): each path as a failing test, ignored
// until the design ruling. Every test asserts the safe outcome, so it is
// red while the path is open.
// ========================================================================
/// `signer` signs a one-transaction commit of `pay` (its `alg`, `now`,
/// `tmb` filled in) on `p`, introducing `new` if given.
pub(crate) async fn sign_commit(
    p: &mut cyphr::Principal,
    signer: &Kp,
    mut pay: serde_json::Value,
    new: Option<&Kp>,
    now: i64,
) {
    pay["alg"] = signer.alg.clone().into();
    pay["now"] = now.into();
    pay["tmb"] = signer.tmb.to_b64().into();
    // The wire form is canonical (sorted) JSON; sign exactly that.
    if let Some(obj) = pay.as_object_mut() {
        obj.sort_keys();
    }
    let pay = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, new.map(Kp::key))
        .expect("apply");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
}

/// The verdict a peer holds: (Error?, `/tip` commit id, the heads). In Error
/// `/tip` names no single tip, so the commit id is null.
pub(crate) async fn verdict(
    app: &axum::Router,
    state: &cyphr_server::AppState,
    id: &cyphr::PrincipalGenesis,
) -> (bool, serde_json::Value, Vec<String>) {
    let assessed = state.engine.assess(id).await.expect("assess");
    (
        assessed.consensus == cyphr_storage::engine::Consensus::Error,
        tip_payload(app.clone(), id).await["commit_id"].clone(),
        assessed.heads.iter().map(ToString::to_string).collect(),
    )
}

/// The commit id of `p`'s commit at `i`.
pub(crate) fn commit_id_at(p: &cyphr::Principal, i: usize) -> serde_json::Value {
    let id = p.commits().nth(i).expect("commit").tr().0.tagged_first();
    serde_json::Value::String(id.expect("commit id").to_string())
}

impl Theft {
    pub(crate) fn shared_indices(&self) -> Vec<usize> {
        (0..self.n).collect()
    }
}
