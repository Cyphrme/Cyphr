//! The core's one signing API: a draft of a coz (`typ`, `now`, its own
//! members, an explicit pay encoding) signed by a `Signer`, which alone
//! supplies `alg` and `tmb`. Every hand-built pay-and-sign sequence in the
//! workspace is replaced by it, so what it writes must be what the corpus
//! already pins, and a draft must not be able to contradict its signer.
//!
//! # Pinned API (the coupling to the not-yet-written implementation)
//!
//! ```ignore
//! // cyphr (module and paths are the implementer's to adapt)
//! pub enum PayEncoding { Canonical, AsBuilt }   // Canonical: members sorted
//! pub struct CozDraft { .. }
//! impl CozDraft {
//!     pub fn new(typ: &str, now: i64, fields: serde_json::Map<String, Value>,
//!                encoding: PayEncoding) -> Self;
//!     pub async fn sign<S: Signer + ?Sized>(&self, signer: &S)
//!         -> cyphr::error::Result<cyphr::replay::StoredCoz>;
//! }
//! ```
//!
//! Red today by compile failure: the API does not exist. The properties
//! below are not plastic; adapt only `draft_coz`, the one place this file
//! names the API.
//!
//! Why a file of its own: the API has no existing test table, and a test
//! that does not compile must not take the shared `it` binary down with it.
//!
//! Run: `cd rs && cargo test -p cyphr --test sign_api`

use cyphr::replay::StoredCoz;
use cyphr::{CozDraft, PayEncoding};
use serde_json::{Map, Value, json};
use test_fixtures::kit::Kp;

/// The one adaptation point: sign a `Canonical` draft of `typ`/`now`/`fields`
/// as `key`.
async fn draft_coz(
    key: &Kp,
    typ: &str,
    now: i64,
    fields: Map<String, Value>,
) -> cyphr::error::Result<StoredCoz> {
    CozDraft::new(typ, now, fields, PayEncoding::Canonical)
        .sign(&key.signer())
        .await
}

/// Claim: the API's output is the corpus's coz, byte for byte. The vector is
/// the first coz of `ed25519_account_adds_es256_key` (a `key/create` by an
/// Ed25519 key, whose signatures are deterministic), so `alg`, `tmb`, the
/// Canonical member order, and the stored wire form are all pinned against
/// bytes the Rust generator wrote and the other implementations replay.
///
/// Turns red if: the output differs from the corpus in any byte (member
/// order, a missing or extra member, the wire writer), or the API is absent.
#[tokio::test]
async fn a_canonical_draft_signs_the_corpus_coz_byte_for_byte() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/golden/algorithm_diversity/ed25519_account_adds_es256_key.json");
    let vector: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read vector")).expect("vector json");
    let coz = &vector["commits"][0]["txs"][0][0];
    let want = serde_json::to_vec(&json!({"pay": coz["pay"], "sig": coz["sig"]})).expect("wire");

    let eve = Kp::pool("eve_ed25519");
    let mut fields = Map::new();
    fields.insert("id".into(), coz["pay"]["id"].clone());
    let got = draft_coz(
        &eve,
        coz["pay"]["typ"].as_str().expect("typ"),
        coz["pay"]["now"].as_i64().expect("now"),
        fields,
    )
    .await
    .expect("a well-formed draft signs");

    assert_eq!(
        String::from_utf8_lossy(&got.to_wire()),
        String::from_utf8_lossy(&want)
    );
}

/// Claim: `alg` and `tmb` come from the signer alone; a draft that names
/// either itself is refused rather than signed, so a coz can never claim a
/// key it was not signed by. The control (the same draft without them)
/// signs, so the member is the only difference.
///
/// Turns red if: a draft carrying `alg` or `tmb` signs, or the control is
/// refused.
#[tokio::test]
async fn a_draft_naming_alg_or_tmb_is_refused() {
    let eve = Kp::pool("eve_ed25519");
    let typ = "cyphr.me/cyphr/key/create";
    draft_coz(&eve, typ, 1_700_000_000, Map::new())
        .await
        .expect("control: a draft with neither signs");
    for member in ["alg", "tmb"] {
        let mut fields = Map::new();
        fields.insert(member.into(), json!("ES256"));
        let outcome = draft_coz(&eve, typ, 1_700_000_000, fields).await;
        assert!(outcome.is_err(), "a draft naming `{member}` was signed");
    }
}
