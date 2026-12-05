//! The push response's `blob_hashes` are text a client reads, so each entry
//! names its algorithm: `BLAKE3:<b64ut>`. A bare 64-digit hex string is the
//! unlabelled form a client would have to guess the algorithm of.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;

mod common;

use common::{
    build_genesis_push_body, envelope_payload, golden_principal_id, keyless_server, load_pool,
    post_json,
};

/// The one place the label spelling lives.
const LABEL: &str = "BLAKE3";

/// Claim: every `blob_hashes` entry of a 201 genesis push is the label, a
/// colon and the b64ut of 32 bytes, and none is a bare 64-hex string. Turns
/// red while the response prints `Blake3Hash` as bare hex. End-to-end: one
/// `AppState`, one push (about a second).
#[tokio::test]
#[ignore = "RED(labelled-blob-address): blob_hashes entries are 64 bare hex digits"]
async fn push_blob_hashes_are_labelled() {
    let pool = load_pool();
    let principal_id = golden_principal_id(&pool).await;
    let body = build_genesis_push_body(&pool, &principal_id, 1_700_000_000).await;
    let (state, _dir) = keyless_server();
    let app = build_router(state);

    let (status, envelope) = post_json(app, "/push", body).await;
    assert_eq!(status, StatusCode::CREATED, "{envelope}");
    let hashes = envelope_payload(&envelope)["blob_hashes"]
        .as_array()
        .expect("blob_hashes array");
    assert!(!hashes.is_empty(), "a genesis push reports its blobs");
    for h in hashes {
        let text = h.as_str().expect("string entry");
        assert!(
            !(text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())),
            "bare hex blob hash: {text}"
        );
        let tail = text
            .strip_prefix(&format!("{LABEL}:"))
            .unwrap_or_else(|| panic!("blob hash {text} lacks the {LABEL}: label"));
        let bytes = Base64UrlUnpadded::decode_vec(tail)
            .unwrap_or_else(|e| panic!("blob hash {text} tail is not b64ut: {e}"));
        assert_eq!(bytes.len(), 32, "blob hash {text} is not 32 bytes");
    }
}
