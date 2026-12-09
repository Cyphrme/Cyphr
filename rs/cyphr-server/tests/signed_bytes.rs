//! A signed pay is verified over the bytes the sender signed, never over a
//! re-serialisation of what parsed. The three server routes that take one
//! (`POST /revoke`, `POST /resync`, a bearer token at `POST /auth/session`)
//! must agree on it.
//!
//! Claims no other test closes: a pay repeating a member is refused as
//! malformed, not de-duplicated and accepted; the revoke size limit counts
//! the received pay bytes; and, as a guard for the move to received bytes,
//! a validly signed non-compact pay stays accepted (it is today, because
//! the signature is over coz's canonical hash, so those rows are green at
//! baseline). A tampered byte is
//! already refused (`naked_revoke.rs`, `token_labels.rs`, `resync.rs`),
//! so it is not repeated here.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test signed_bytes`

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};
use test_fixtures::kit::{Kp, b64, wall_clock};

const AUDIENCE: &str = "cyphr.me";
const T: i64 = 1_700_000_000;

#[derive(Clone, Copy, Debug)]
enum Route {
    Revoke,
    Resync,
    Token,
    Login,
}

/// How the signed pay is spelled on the wire.
#[derive(Clone, Copy, Debug)]
enum Form {
    /// Pretty-printed, validly signed.
    Spaced,
    /// A member written twice, validly signed over those bytes.
    Repeated,
    /// Compact, with every non-ASCII character written as a `\u` escape,
    /// validly signed over those bytes: serde would print it back raw.
    Escaped,
    /// Revoke only: compact it is under `RVK_MAX_SIZE`, spaced it is over.
    OversizeSpaced,
}

/// What the route answers: the status and, where it refuses, the whole
/// message (`None`: the answer is a success).
struct Want {
    status: StatusCode,
    error: Option<String>,
}

/// A keyed server with `golden`'s implicit principal pushed; its tip root.
async fn rig() -> (
    Arc<AppState>,
    cyphr::PrincipalGenesis,
    String,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    let state = Arc::new(common::app_state(config).expect("open AppState"));
    let golden = Kp::pool("golden");
    let mut principal = cyphr::Principal::implicit(golden.key())
        .await
        .expect("genesis");
    let blobs = test_fixtures::bundle::genesis_bundle(&mut principal, &golden, &[], T)
        .await
        .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, resp) = common::post_json(
        build_router(state.clone()),
        "/push",
        common::push_body(&pg, &blobs),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp:?}");
    let pr = serde_json::to_value(principal.pr_tagged().expect("pr"))
        .expect("pr value")
        .as_str()
        .expect("pr string")
        .to_owned();
    (state, pg, pr, dir)
}

/// `pay` (members in order) spelled as `form`: the wire bytes, and the
/// compact pay the signature is made over.
/// `repeat` names the member written a second time for `Repeated`.
fn spell(members: &[(&str, serde_json::Value)], form: Form, repeat: &str) -> (String, String) {
    let mut obj = serde_json::Map::new();
    for (k, v) in members {
        obj.insert((*k).to_owned(), v.clone());
    }
    let value = serde_json::Value::Object(obj);
    let compact = serde_json::to_string(&value).expect("pay");
    match form {
        Form::Escaped => {
            let escaped = compact.replace('\u{e9}', "\\u00e9");
            (escaped.clone(), escaped)
        },
        Form::Spaced | Form::OversizeSpaced => {
            (serde_json::to_string_pretty(&value).expect("pay"), compact)
        },
        // The signature is over the de-duplicated pay (coz refuses to hash a
        // repeat), which is what a verifier that parses and re-serialises
        // would check the repeated bytes against.
        Form::Repeated => {
            let dup = members.iter().find(|(k, _)| *k == repeat).expect("member");
            let dup = format!(",{}:{}", serde_json::json!(dup.0), dup.1);
            (format!("{}{dup}}}", &compact[..compact.len() - 1]), compact)
        },
    }
}

fn sig_of(key: &Kp, signed: &str) -> String {
    b64(&key.sign_bytes(signed.as_bytes()).0)
}

async fn post(state: &Arc<AppState>, uri: &str, body: String) -> (StatusCode, serde_json::Value) {
    common::post_json(build_router(state.clone()), uri, body).await
}

/// Drive one route with the pay spelled as `form`; the route's answer.
async fn drive(route: Route, form: Form) -> (StatusCode, serde_json::Value) {
    let (state, pg, pr, _dir) = rig().await;
    let golden = Kp::pool("golden");
    let tmb = golden.tmb.to_b64();
    match route {
        Route::Revoke => {
            let mut members = vec![
                ("alg", golden.alg.clone().into()),
                ("now", T.into()),
                ("rvk", T.into()),
                ("tmb", tmb.into()),
                ("typ", "cyphr.me/cyphr/key/revoke".into()),
            ];
            if matches!(form, Form::OversizeSpaced) {
                // Compact the pay is 5 bytes under the limit; the pretty
                // form's whitespace carries it over.
                let (_, bare) = spell(&members, Form::Spaced, "now");
                let room = coz::RVK_MAX_SIZE - 5 - bare.len() - r#","pad":"""#.len();
                members.push(("pad", "A".repeat(room).into()));
            }
            let (pay, signed) = spell(&members, form, "now");
            let body = format!(
                r#"{{"pay":{pay},"sig":"{}","keys":[{{"alg":"{}","pub":"{}"}}]}}"#,
                sig_of(&golden, &signed),
                golden.alg,
                b64(&golden.pubb)
            );
            post(&state, "/revoke", body).await
        },
        Route::Resync => {
            let members = [
                ("alg", golden.alg.clone().into()),
                ("id", pr.into()),
                ("now", (T + 1).into()),
                ("tmb", tmb.into()),
                ("typ", "cyphr.me/cyphr/resync/create".into()),
            ];
            let (pay, signed) = spell(&members, form, "now");
            let body = format!(
                r#"{{"principal_id":"{pg}","coz":{{"pay":{pay},"sig":"{}"}},"line":[]}}"#,
                sig_of(&golden, &signed)
            );
            post(&state, "/resync", body).await
        },
        Route::Login => {
            let members = [
                ("alg", golden.alg.clone().into()),
                ("now", wall_clock().into()),
                ("pad", "\u{e9}".into()),
                ("pg", pg.to_string().into()),
                ("tmb", tmb.into()),
                (
                    "typ",
                    format!("{AUDIENCE}/user/login/request/create").into(),
                ),
            ];
            let (pay, signed) = spell(&members, form, "now");
            let body = format!(r#"{{"pay":{pay},"sig":"{}"}}"#, sig_of(&golden, &signed));
            post(&state, "/auth/login", body).await
        },
        Route::Token => {
            let identity = state.identity().expect("keyed server");
            let members = [
                ("alg", identity.alg().name().into()),
                ("aud", AUDIENCE.into()),
                ("exp", (wall_clock() + 300).into()),
                (
                    "ltmb",
                    golden.key().tmb_tagged().expect("tmb").to_string().into(),
                ),
                ("now", wall_clock().into()),
                ("perms", serde_json::json!([])),
                ("pg", pg.to_string().into()),
                (
                    "tmb",
                    Base64UrlUnpadded::encode_string(
                        identity
                            .alg()
                            .compute_thumbprint(identity.pub_key())
                            .expect("tmb")
                            .as_ref(),
                    )
                    .into(),
                ),
                ("typ", cyphr_net::login::BEARER_TYP.into()),
            ];
            let (pay, signed) = spell(&members, form, "exp");
            let (alg, prv) = common::server_key(
                state
                    .config
                    .signing_key_path
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .expect("keyed server"),
            );
            let (sig, _) = test_fixtures::sign_unchecked(&alg, &prv, signed.as_bytes())
                .expect("the server key signs");
            let token = format!(r#"{{"pay":{pay},"sig":"{}"}}"#, b64(&sig));
            post(&state, "/auth/session", token).await
        },
    }
}

/// Claim: each route verifies the received pay bytes. Every row is run and
/// every mismatch reported, so one red run shows all the reasons.
#[tokio::test]
async fn signed_pay_is_verified_over_the_received_bytes() {
    let rows: Vec<(Route, Form, Want)> = vec![
        (
            Route::Revoke,
            Form::Spaced,
            Want {
                status: StatusCode::OK,
                error: None,
            },
        ),
        (
            Route::Resync,
            Form::Spaced,
            Want {
                status: StatusCode::OK,
                error: None,
            },
        ),
        (
            Route::Token,
            Form::Spaced,
            Want {
                status: StatusCode::OK,
                error: None,
            },
        ),
        (
            Route::Revoke,
            Form::Repeated,
            Want {
                status: StatusCode::BAD_REQUEST,
                error: Some("naked revoke is malformed: a member is repeated".into()),
            },
        ),
        (
            Route::Resync,
            Form::Repeated,
            Want {
                status: StatusCode::BAD_REQUEST,
                error: Some("resync proof is malformed: a member is repeated".into()),
            },
        ),
        (
            Route::Token,
            Form::Repeated,
            Want {
                status: StatusCode::UNAUTHORIZED,
                error: Some("bearer token rejected: a member is repeated".into()),
            },
        ),
    ];
    let mut failures = Vec::new();
    for (route, form, want) in rows {
        let (status, body) = drive(route, form).await;
        let error = common::envelope_payload(&body)["error"]
            .as_str()
            .map(str::to_owned);
        let ok = status == want.status && (want.error.is_none() || error == want.error);
        if !ok {
            failures.push(format!(
                "{route:?}/{form:?}: want {} {:?}, got {status} {error:?}",
                want.status, want.error
            ));
        }
    }

    // The revoke limit counts the received pay: the size in the refusal is
    // the spaced pay's, and the pay is over the limit only that way.
    let (status, body) = drive(Route::Revoke, Form::OversizeSpaced).await;
    let error = common::envelope_payload(&body)["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let ok = status == StatusCode::BAD_REQUEST
        && error.starts_with("revoke payload is ")
        && error.ends_with(&format!("bytes, over the {}-byte limit", coz::RVK_MAX_SIZE));
    if !ok {
        failures.push(format!(
            "Revoke/OversizeSpaced: want 400 TooLarge, got {status} {error:?}"
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Claim: the login route verifies the received pay bytes, as the three
/// routes above do: a pay written with a `\u` escape, validly signed over
/// those bytes, logs in; a pay repeating a member is refused as malformed
/// (400), not de-duplicated to the last. The spaced pay is the control (the
/// signature is over coz's canonical hash, so whitespace never mattered).
/// Turns red while the login is checked over `serde_json::to_vec` of the
/// parsed pay.
#[tokio::test]
async fn login_pay_is_verified_over_the_received_bytes() {
    let rows = [
        (Form::Spaced, StatusCode::OK),
        (Form::Escaped, StatusCode::OK),
        (Form::Repeated, StatusCode::BAD_REQUEST),
    ];
    let mut failures = Vec::new();
    for (form, want) in rows {
        let (status, body) = drive(Route::Login, form).await;
        if status != want {
            let error = common::envelope_payload(&body)["error"].clone();
            failures.push(format!("Login/{form:?}: want {want}, got {status} {error}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Claim: a peer's signed statement in a `/patch` answer is verified over
/// the bytes received, as the routes above verify theirs: the served
/// statement re-signed with one ASCII character of its `pg` written as a
/// `\u` escape verifies under the server's key, and so does the same
/// statement written plainly (the control). serde would print the escaped
/// character back plain, which no longer matches what the signer signed.
/// Turns red while the statement is verified over `serde_json::to_vec` of
/// the parsed pay.
#[tokio::test]
async fn a_patch_statement_is_verified_over_the_received_bytes() {
    let (state, identity, dir) = common::attestor_server().await;
    let golden = Kp::pool("golden");
    let mut principal = cyphr::Principal::implicit(golden.key())
        .await
        .expect("genesis");
    let blobs = test_fixtures::bundle::genesis_bundle(&mut principal, &golden, &[], T)
        .await
        .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, resp) = common::post_json(
        build_router(state.clone()),
        "/push",
        common::push_body(&pg, &blobs),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp:?}");
    let key = cyphr::Key::from_pub_key(identity.alg().name(), identity.pub_key().to_vec())
        .expect("the server key");
    let (alg, prv) = common::server_key(dir.path());
    let (_, served) =
        common::get_json(build_router(state.clone()), &format!("/patch?pg={pg}")).await;
    let pay = serde_json::to_string(&served["statement"]["coz"]["pay"]).expect("pay");
    let plain_pg = format!(r#""pg":"{pg}""#);
    assert!(
        pay.contains(&plain_pg),
        "the statement names its principal: {pay}"
    );

    let respelled = |pay: &str| {
        let (sig, _) = test_fixtures::sign_unchecked(&alg, &prv, pay.as_bytes())
            .expect("the server key signs");
        let mut body = served.clone();
        body["statement"]["coz"]["pay"] = "@pay@".into();
        body["statement"]["coz"]["sig"] = b64(&sig).into();
        serde_json::to_string(&body)
            .expect("body")
            .replace(r#""@pay@""#, pay)
    };
    let escaped = pay.replacen(&plain_pg, &plain_pg.replacen('S', "\\u0053", 1), 1);
    assert_ne!(escaped, pay, "the escape must change the spelling");
    for (what, spelling) in [("plain", &pay), ("escaped", &escaped)] {
        let verified =
            cyphr_net::verify_patch_body(respelled(spelling).as_bytes(), &pg, Some(&key));
        assert!(verified.is_ok(), "{what} statement: {:?}", verified.err());
    }
}

/// Claim: the challenge a login returns is verified over the pay the server
/// signed as received, as the login's own pay is: the issued challenge
/// re-signed by the server key with one ASCII character of its `typ`
/// written as a `\u` escape redeems, and so does the challenge as issued
/// (the control). serde would print the escaped character back plain,
/// which no longer matches what the issuer signed.
/// Turns red while the challenge is verified over `serde_json::to_vec` of
/// the parsed pay.
#[tokio::test]
async fn a_login_challenge_is_verified_over_the_received_bytes() {
    let (state, pg, _pr, dir) = rig().await;
    let golden = Kp::pool("golden");
    let (alg, prv) = common::server_key(dir.path());

    let login_with = |challenge_pay: &str, challenge_sig: &str, nonce: &str| {
        let members = [
            ("alg", golden.alg.clone().into()),
            ("challenge", nonce.into()),
            ("now", wall_clock().into()),
            ("pg", pg.to_string().into()),
            ("tmb", golden.tmb.to_b64().into()),
            (
                "typ",
                format!("{AUDIENCE}/user/login/request/create").into(),
            ),
        ];
        let (pay, signed) = spell(&members, Form::Spaced, "now");
        format!(
            r#"{{"pay":{pay},"sig":"{}","challenge":{{"pay":{challenge_pay},"sig":"{challenge_sig}"}}}}"#,
            sig_of(&golden, &signed)
        )
    };
    let issue = || async {
        let (status, reply) = post(&state, "/auth/challenge", String::new()).await;
        assert_eq!(status, StatusCode::OK, "{reply:?}");
        let challenge = common::envelope_payload(&reply)["challenge"].clone();
        let nonce = challenge["pay"]["nonce"]
            .as_str()
            .expect("nonce")
            .to_owned();
        let pay = serde_json::to_string(&challenge["pay"]).expect("pay");
        (pay, nonce)
    };

    let (pay, nonce) = issue().await;
    let (sig, _) = test_fixtures::sign_unchecked(&alg, &prv, pay.as_bytes()).expect("sign");
    let (status, reply) = post(&state, "/auth/login", login_with(&pay, &b64(&sig), &nonce)).await;
    assert_eq!(status, StatusCode::OK, "control, plain pay: {reply:?}");

    let (pay, nonce) = issue().await;
    let plain = format!(r#""typ":"{AUDIENCE}"#);
    let escaped = pay.replacen(&plain, &plain.replacen('c', "\\u0063", 1), 1);
    assert_ne!(escaped, pay, "the escape must change the spelling: {pay}");
    let (sig, _) = test_fixtures::sign_unchecked(&alg, &prv, escaped.as_bytes()).expect("sign");
    let (status, reply) = post(
        &state,
        "/auth/login",
        login_with(&escaped, &b64(&sig), &nonce),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "escaped pay: {reply:?}");
}
