//! The per-principal count quota holds however the pusher spells the
//! principal id. A principal is reachable under its PG and under each
//! labelled hash variant of it; the quota fence must count the one
//! principal, not one count per spelling.

mod common;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::StateDigest;
use cyphr::replay::WireBundle;
use proptest::prelude::*;

const NOW: i64 = 1_700_100_000;

struct Kp {
    alg: String,
    prv: Vec<u8>,
    pubb: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp(pool: &test_fixtures::Pool, name: &str) -> Kp {
    let pk = pool.get(name).expect("pool key");
    Kp {
        alg: pk.alg.clone(),
        prv: pk
            .prv
            .as_ref()
            .map(|p| Base64UrlUnpadded::decode_vec(p).expect("prv b64"))
            .unwrap_or_default(),
        pubb: Base64UrlUnpadded::decode_vec(&pk.pub_key).expect("pub b64"),
        tmb: pk.compute_tmb().expect("tmb"),
    }
}

/// A principal over three genesis keys of three algorithms, so its PG has
/// one labelled spelling per hash algorithm, and its genesis push body.
async fn multi_alg_principal(
    pool: &test_fixtures::Pool,
) -> (
    String,
    cyphr::PrincipalGenesis,
    Vec<cyphr::PrincipalGenesis>,
) {
    let keys = [
        kp(pool, "golden"),
        kp(pool, "diana_es384"),
        kp(pool, "eve_ed25519"),
    ];
    let key_of =
        |k: &Kp| cyphr::Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key");
    let mut p = cyphr::Principal::implicit(key_of(&keys[0]))
        .await
        .expect("genesis");
    let others: Vec<cyphr::Key> = keys[1..].iter().map(key_of).collect();
    let signer =
        cyphr::signer::SoftwareSigner::new(&keys[0].alg, &keys[0].prv, &keys[0].pubb, &keys[0].tmb);
    let blobs: Vec<Vec<u8>> = p
        .commit_genesis(&signer, &others, NOW + 2, "cyphr.me")
        .await
        .expect("genesis commit")
        .iter()
        .map(|c| serde_json::to_vec(c).expect("coz"))
        .collect();
    let id = test_fixtures::bundle::genesis_id(&common::bundle_of(&blobs)).expect("PG");
    let entries = cyphr_storage::export_commits(&p).expect("export");
    let body = common::push_body(&id, &entries[0].bundle().expect("bundle"));

    let mut spellings = vec![id.clone()];
    let mh = p.pg().expect("PG established").as_multihash();
    for alg in mh.algorithms() {
        let tagged = mh.tagged(alg).expect("variant").to_string();
        spellings.push(tagged.parse().expect("a labelled variant is a PG"));
    }
    (body, id, spellings)
}

/// A distinct data action (`msg` tells them apart) signed by `golden`.
fn action_blob(pool: &test_fixtures::Pool, msg: &str) -> Vec<u8> {
    let g = pool.get("golden").expect("golden");
    let mut pay = serde_json::json!({
        "alg": g.alg, "msg": msg, "now": NOW + 10,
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

/// A server with `count_quota = quota` holding the principal's genesis
/// commit (one held item).
async fn server_at_genesis(quota: u64, genesis_body: String) -> common::multi::Instance {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\n\n[limits]\ncount_quota = {quota}\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let server = common::multi::Instance::from_config_file(&config, tmp).await;
    let (status, reply) = server.post("/push", genesis_body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "genesis is the first held item: {reply:?}"
    );
    server
}

/// What the store holds for the one principal: its commits plus its
/// actions, summed over every spelling so the count does not depend on
/// which spelling the store keys actions under.
async fn held(server: &common::multi::Instance, spellings: &[cyphr::PrincipalGenesis]) -> u64 {
    let commits = server
        .state
        .engine
        .get_tip(&spellings[0])
        .await
        .expect("tip")
        .map_or(0, |t| t.commit_count);
    let mut actions = 0;
    let mut seen = std::collections::BTreeSet::new();
    // The PG's own spelling is also one of its labelled variants: count it once.
    for s in spellings.iter().filter(|s| seen.insert(s.to_string())) {
        actions += cyphr_storage::index::Indexer::action_count(server.state.engine.indexer(), s)
            .await
            .expect("action count");
    }
    commits + actions
}

/// Push one distinct action for the principal under `spelling`.
async fn push_action(
    server: &common::multi::Instance,
    pool: &test_fixtures::Pool,
    spelling: &cyphr::PrincipalGenesis,
    n: usize,
) -> StatusCode {
    let body = common::push_body(
        spelling,
        &WireBundle::actions(vec![action_blob(pool, &format!("a{n}"))]),
    );
    server.post("/push", body).await.0
}

/// Push the spelling sequence; return each status.
async fn run(quota: u64, sequence: &[usize]) -> (Vec<StatusCode>, u64) {
    let pool = common::load_pool();
    let (genesis, _id, spellings) = multi_alg_principal(&pool).await;
    let server = server_at_genesis(quota, genesis).await;
    let mut statuses = Vec::new();
    for (n, &s) in sequence.iter().enumerate() {
        statuses.push(push_action(&server, &pool, &spellings[s % spellings.len()], n).await);
    }
    let total = held(&server, &spellings).await;
    (statuses, total)
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 6,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    /// Claim: with `count_quota = q`, however the pusher mixes the
    /// principal's spellings, a push is refused with the quota's 402
    /// exactly when the principal already holds q items, and it never
    /// holds more than q.
    /// End-to-end: yes (`POST /push`). Turns red if any spelling reads its
    /// own count: that spelling keeps answering 201 past q.
    #[test]
    #[ignore = "RED(quota-counts-the-principal-not-the-spelling): alias spellings read their own count and keep getting 201 past count_quota"]
    fn the_quota_counts_the_principal_whatever_the_spelling(
        quota in 2u64..=5,
        spelling_seq in proptest::collection::vec(0usize..4, 6..9),
    ) {
        let (statuses, total) = block_on(run(quota, &spelling_seq));
        let mut held_model = 1u64; // the genesis commit
        for (i, status) in statuses.iter().enumerate() {
            if held_model >= quota {
                prop_assert_eq!(
                    *status,
                    StatusCode::PAYMENT_REQUIRED,
                    "push {} (spelling {}) with {} held of quota {} must be refused 402; \
                     statuses {:?}",
                    i, spelling_seq[i], held_model, quota, statuses
                );
            } else {
                prop_assert!(status.is_success(), "push {} under the quota refused: {}", i, status);
                held_model += 1;
            }
        }
        prop_assert!(
            total <= quota,
            "held {} exceeds count_quota {}; statuses {:?}", total, quota, statuses
        );
    }

    /// Claim (metamorphic): the accepted/refused sequence for n actions is
    /// the same whether every push uses one spelling or the spellings
    /// alternate.
    /// End-to-end: yes. Turns red if alternating spellings gets more
    /// acceptances than the single spelling.
    #[test]
    #[ignore = "RED(quota-counts-the-principal-not-the-spelling): alternating spellings is accepted past the quota a single spelling is refused at"]
    fn alternating_spellings_match_a_single_spelling(
        quota in 2u64..=4,
        n in 5usize..8,
    ) {
        let single = vec![0usize; n];
        let alternating: Vec<usize> = (0..n).map(|i| i % 3).collect();
        let (a, _) = block_on(run(quota, &single));
        let (b, _) = block_on(run(quota, &alternating));
        prop_assert_eq!(a, b, "quota {}", quota);
    }
}
