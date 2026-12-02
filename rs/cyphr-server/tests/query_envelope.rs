//! A query string that does not parse is refused with the JSON envelope like
//! every other refusal, not with axum's plain-text rejection (F21): `AppQuery`
//! in place of the bare `Query<..>` on each route that takes one.
//!
//! Red at 34c5bb67: each route answers 400 with a plain-text body, which is
//! not an envelope.

use axum::http::StatusCode;
use cyphr_server::build_router;

mod common;

use common::{envelope_payload, get_json, keyless_server};

/// Every GET route that takes a query, with a query that cannot parse: a pg
/// that is no digest, a missing required parameter.
const BAD_QUERIES: [&str; 7] = [
    "/tip?pg=not-a-digest",
    "/branches?pg=not-a-digest",
    "/evidence?pg=not-a-digest",
    "/resync?pg=not-a-digest",
    "/patch?pg=not-a-digest",
    "/proof?pg=SHA-256%3AjhNcGzDHW0GmtGhlH3Kd_NfJpFIoHDeqK-PfJ3FmO9E&size=1",
    "/revoked",
];

/// Claim: on each of the seven routes a bad query is a 400 whose body is the
/// envelope (`v` 1, an `error` string in the payload).
/// End-to-end: yes (the router). Turns red on a plain-text rejection.
#[tokio::test]
async fn a_bad_query_parameter_returns_the_json_envelope_on_each_route() {
    let (state, _dir) = keyless_server();
    let app = build_router(state);
    for target in BAD_QUERIES {
        let (status, body) = get_json(app.clone(), target).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{target}: {body:?}");
        assert!(
            body["v"] == 1 && envelope_payload(&body)["error"].is_string(),
            "{target}: the refusal is not the envelope: {body:?}"
        );
    }
}
