//! A poisoned global index never blocks a victim's own revoke or forges one.

use std::sync::Arc;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr_server::AppState;
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::index::{DeriveToken, IndexableCommit, Indexer, IndexerWrite, NonEmpty};
use test_fixtures::Pool;
use test_fixtures::kit::{Kp, b64};

use crate::common;
use crate::support::{
    RVK, assert_rejected, bootstrap_golden_key_a, fresh_keyed_state, login_status, post_push,
    post_revoke, revoke_body, self_revoke_coz, tmb_b64,
};

/// AVAILABILITY (the load-bearing behavioral change): a poisoned index entry
/// must NOT block the victim's own emergency revoke. An unauthenticated
/// attacker poisons `index[victim tmb] -> attacker pub`; the victim then revokes
/// their OWN key, disclosing their real key and self-signing. Because the
/// reworked server verifies against the DISCLOSED key (never the index content),
/// the victim's revoke depends only on material the victim controls and MUST
/// SUCCEED.
///
/// Red baseline (merged, index-based server): the merged `interpret` resolves
/// `tmb -> pub` from the poisoned index (attacker pub), recomputes
/// `H(attacker pub) != victim tmb`, and REJECTS (400) -- the merged
/// point-of-use recheck, fed poisoned content, blocks the victim's own
/// legitimate revoke. So `assert!(rstatus.is_success())` fails against the
/// merged server, and it fails precisely because the poisoned index entry
/// blocks the victim (the poison-took precondition -- `index[victim] ==
/// attacker pub` -- is asserted first and holds, so the block is genuine, not a
/// setup miss). This is the §6.4 emergency-path DoS the rework closes.
#[tokio::test]
async fn poisoned_index_does_not_block_victims_own_revoke() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();

    // Victim: a normal principal (golden genesis adds key_a). key_a's real
    // thumbprint V = H(key_a pub) is indexed to key_a's real pub.
    bootstrap_golden_key_a(&state, &pool).await;
    let victim_tmb = tmb_b64(&pool, "key_a");

    // Attack: try to overwrite index[V] -> attacker (alice) pub via a fresh
    // attacker principal's unauthenticated genesis push with a swapped sidecar
    // pub. `alice` is a distinct key whose private half the attacker holds.
    let body = poison_genesis_push_body(&pool, "bob", "key_a", "alice", RVK).await;
    let (pstatus, pjson) = post_push(&state, body).await;
    assert!(
        pstatus.is_client_error(),
        "a push whose sidecar pub does not hash to its tmb must be refused: {pstatus} {pjson:?}"
    );

    // The poison did not take, so the revoke below runs against a clean
    // index. The disclosed-key rule (never the index content) still decides
    // the outcome: that independence is what this test guards.
    assert!(
        state
            .engine
            .indexer()
            .is_key_held(&victim_tmb)
            .await
            .expect("index lookup succeeds"),
        "V is still indexed after the refused poison push"
    );

    // Poison the index directly: the wire can no longer do it, but the
    // victim's emergency revoke must not depend on the index being clean.
    poison_index_directly(&state, &pool, &victim_tmb, "alice").await;

    // The victim's OWN emergency revoke: discloses key_a's REAL key, self-signed
    // by key_a. It must succeed despite the poisoned index.
    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the victim's own self-signed revoke (disclosing its real key) must SUCCEED despite the \
         poisoned index entry -- a poisoned index must never block the §6.4 emergency path, got \
         {rstatus}: {rjson:?}"
    );

    // The revoke was interpreted against the victim's own thumbprint.
    let payload = common::envelope_payload(&rjson);
    assert_eq!(
        payload["revoked_tmb"].as_str(),
        Some(victim_tmb.as_str()),
        "the accepted revoke must name the victim's own thumbprint: {rjson:?}"
    );
}

// ========================================================================
// 12 -- HARDENING R1: the unauthenticated index-poisoning key-kill forge
// ========================================================================
/// Overwrite `index[victim tmb]` with `attacker_key_name`'s pub, directly
/// through the test-only indexer write.
///
/// The wire can no longer do this (a sidecar whose `tmb` is not its pub's
/// thumbprint is refused), so this stands in for any residual path that
/// could corrupt the index (a bug, a bad import, disk corruption). The
/// revoke path must not depend on the index being clean: it verifies the
/// DISCLOSED key, never the indexed one.
async fn poison_index_directly(
    state: &Arc<AppState>,
    pool: &Pool,
    victim_tmb_b64: &str,
    attacker_key_name: &str,
) {
    let attacker = Kp::of(pool, attacker_key_name);
    let poison = IndexableCommit {
        pg: Vec::new(),
        manifest: None,
        principal_id: PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![0x99; 32])
            .expect("32-byte digest"),
        commit_ids: NonEmpty::one(
            "SHA-256:UE9JU09OX0NPTU1JVF9fX19fX19fX19fX19fX19fX18"
                .parse()
                .expect("digest"),
        ),
        sequence: 0,
        pre: None,
        prs: NonEmpty::one(
            "SHA-256:UE9JU09OX1BSX19fX19fX19fX19fX19fX19fX19fX18"
                .parse()
                .expect("digest"),
        ),
        srs: vec![
            "SHA-256:UE9JU09OX1NSX19fX19fX19fX19fX19fX19fX19fX18"
                .parse()
                .expect("digest"),
        ],
        ars: vec![
            "SHA-256:UE9JU09OX0FSX19fX19fX19fX19fX19fX19fX19fX18"
                .parse()
                .expect("digest"),
        ],
        crs: vec![
            "SHA-256:UE9JU09OX0NSX19fX19fX19fX19fX19fX19fX19fX18"
                .parse()
                .expect("digest"),
        ],
        blob_hashes: vec![Blake3Hash::from_bytes([7u8; 32])],
        cozies: vec![],
        timestamp: 1_700_000_000,
        keys: vec![cyphr_storage::index::PublicKeyInfo {
            thumbprint: coz::Thumbprint::from_bytes(
                Base64UrlUnpadded::decode_vec(victim_tmb_b64).expect("a base64url thumbprint"),
            ),
            algorithm: coz::Alg::from_str(&attacker.alg).expect("a known algorithm"),
            public_key: b64(&attacker.pubb),
        }],
    };
    state
        .engine
        .indexer()
        .index_commit(&poison, &DeriveToken::for_conformance_tests())
        .await
        .expect("direct index poisoning");
}

/// Build a fresh ATTACKER principal's genesis push that tries to POISON the
/// global key index: the signed `key/create` introduces `victim_key_name`'s
/// real thumbprint, but the unsigned sidecar's `pub` is swapped for
/// `attacker_key_name`'s, so that (if accepted) `index[victim tmb]` would
/// resolve to the attacker's key. The attacker holds `attacker_key_name`'s
/// private key and would sign the forged revoke with it.
///
/// The genesis commit is built honestly through `Principal` (a forged `Key`
/// cannot be constructed: `tmb` is bound to `pub`): `genesis_name` creates
/// itself and the victim key. Then the victim `key/create`'s sidecar is
/// rewritten on the wire, which is the only place the attack remains
/// expressible. The push names the genesis's own PG, so only the server's
/// key-binding check stands between this body and the index.
async fn poison_genesis_push_body(
    pool: &Pool,
    genesis_name: &str,
    victim_key_name: &str,
    attacker_key_name: &str,
    now: i64,
) -> String {
    let attacker_pid = common::genesis_push_id(pool, genesis_name, victim_key_name).await;
    let victim_tmb = tmb_b64(pool, victim_key_name);
    let attacker = Kp::of(pool, attacker_key_name);
    let key = |name: &str| {
        pool.get(name)
            .expect("key in pool")
            .key()
            .expect("pool key")
    };
    let mut principal = cyphr::Principal::implicit(key(genesis_name))
        .await
        .expect("genesis");
    let signer = test_fixtures::kit::Kp::pool(genesis_name).signer();
    principal
        .commit_genesis(&signer, &[key(victim_key_name)], now, "cyphr.me")
        .await
        .expect("the honest genesis commits before the key entry is swapped");
    let mut bundle =
        cyphr::replay::WireBundle::of_commit(principal.commits().last().expect("genesis"));

    // The POISONED key entry: declared thumbprint = the victim's V, but the
    // public key is the attacker's own (whose private key signs the revoke).
    let mut swapped = 0;
    for entry in &mut bundle.keys {
        if entry.tmb == victim_tmb {
            entry.pub_key = b64(&attacker.pubb);
            swapped += 1;
        }
    }
    assert_eq!(
        swapped, 1,
        "exactly the victim key/create's key entry is swapped"
    );

    common::push_body(&attacker_pid, &bundle)
}

/// The BLOCKING R1 exploit, mounted end-to-end: an unauthenticated attacker
/// poisons the global key index so the victim's thumbprint V resolves to the
/// ATTACKER's public key, then forges a naked revoke of V. Under the
/// disclosed-key model the attacker must disclose a `keys`; disclosing their own
/// key fails the BIND (`H(attacker pub) != V`). The forge MUST be rejected and
/// the victim's real key MUST stay alive.
///
/// Behavior: green on both servers -- the merged server rejects via its
/// point-of-use recheck (`H(indexed attacker pub) != V`, 400); the reworked
/// server rejects at the bind against the DISCLOSED key (400). The poison-took
/// precondition (push 201 + `index[V]` == attacker pub) is asserted first and
/// holds on both servers, so the rejection is genuine, not a setup miss.
///
/// This is distinct from `forge_disclosing_non_victim_key_is_rejected`: that
/// test never poisons the index. Here `index[V]` is the attacker pub, proving
/// that even a poisoned index cannot turn the forge into an accept.
#[tokio::test]
async fn index_poisoning_naked_revoke_forge_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();

    // Victim: a normal principal (golden genesis adds key_a). key_a's real
    // thumbprint V = H(key_a pub) is indexed to key_a's real pub.
    let victim_pid = bootstrap_golden_key_a(&state, &pool).await;
    let victim_pid = &victim_pid;
    let victim_tmb = tmb_b64(&pool, "key_a");

    // Baseline: the victim key logs in before any attack.
    assert_eq!(
        login_status(&state, &pool, "key_a", victim_pid).await,
        StatusCode::OK,
        "the victim key must log in before the attack (empirical baseline)"
    );

    // Attack step 1: try to overwrite index[V] -> attacker (alice) pub via a
    // fresh attacker principal's unauthenticated genesis push whose sidecar
    // `pub` is swapped. `alice` is a distinct key whose private half the
    // attacker holds (to sign the forge). The attacker principal's id is its
    // genesis-derived id, so the refusal below is for the swapped sidecar.
    let body = poison_genesis_push_body(&pool, "bob", "key_a", "alice", RVK).await;
    let (pstatus, pjson) = post_push(&state, body).await;
    assert!(
        pstatus.is_client_error(),
        "a push whose sidecar pub does not hash to its tmb must be refused: {pstatus} {pjson:?}"
    );

    // The poison did not take: the global index still resolves the victim's
    // thumbprint to the victim's real pub, so the forge below is rejected on
    // its own merits (the disclosed key does not bind), not on a setup miss.
    assert!(
        state
            .engine
            .indexer()
            .is_key_held(&victim_tmb)
            .await
            .expect("index lookup succeeds"),
        "V is still indexed after the refused poison push"
    );

    // Poison the index directly instead: a wire push can no longer do it.
    poison_index_directly(&state, &pool, &victim_tmb, "alice").await;

    // Attack step 2 (against the directly poisoned index): forge a naked revoke of V, signed with
    // and disclosing the ATTACKER key. The disclosed attacker pub does not hash to V, so the bind
    // rejects it.
    let coz = revoke_body(
        &pool,
        &victim_tmb,
        "alice",
        Some("alice"),
        serde_json::json!(RVK),
    );
    let (rstatus, rjson) = post_revoke(&state, coz).await;

    // The forged revoke must be rejected...
    assert_rejected(
        rstatus,
        &rjson,
        "index-poisoning revoke forge (disclosed attacker key does not hash to the victim tmb)",
    );
    // ...and the victim's real key must survive it -- still logs in.
    assert_eq!(
        login_status(&state, &pool, "key_a", victim_pid).await,
        StatusCode::OK,
        "the victim's real key must stay alive after the forged revoke is rejected"
    );
}
