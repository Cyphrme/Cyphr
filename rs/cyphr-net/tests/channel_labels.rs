//! The channel's handshake hash travels alone, in the login request claim
//! `h` and in the transport bind statement's `h`. It is the Noise suite's
//! BLAKE2s output, so it names its algorithm: `BLAKE2s:<b64ut>`. A bare
//! digest is refused, never guessed.
//!
//! Requests and statements are built by the library's own constructors and
//! then have `h` replaced, so the one variable is the form of `h`.

mod common;

use common::kp;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::login::{self, LoginRequest, VerifyError};
use cyphr_net::transport::{
    BindStatement, Role, TransportError, assemble_statement, statement_pay,
};
use serde_json::Value;

/// The label spelling of the Noise suite's hash; moves in one place.
const LABEL: &str = "BLAKE2s";
const HASH: [u8; 32] = [7; 32];
const NOW: i64 = 1_700_000_000;

fn labelled(label: &str, bytes: &[u8]) -> String {
    format!("{label}:{}", Base64UrlUnpadded::encode_string(bytes))
}

/// The `h` forms a reader must refuse, each over the bytes of `HASH` or a
/// near miss.
fn refused_forms() -> Vec<(&'static str, String)> {
    let mut other = HASH;
    other[0] ^= 1;
    vec![
        ("bare", Base64UrlUnpadded::encode_string(&HASH)),
        ("wrong label", labelled("SHA-256", &HASH)),
        ("lowercase label", labelled("blake2s", &HASH)),
        ("31 bytes", labelled(LABEL, &HASH[..31])),
        ("33 bytes", labelled(LABEL, &[&HASH[..], &[0u8]].concat())),
        ("empty payload", format!("{LABEL}:")),
        ("padded", format!("{}=", labelled(LABEL, &HASH))),
        ("not base64", format!("{LABEL}:!!!")),
        ("other digest is still well formed", labelled(LABEL, &other)),
    ]
}

async fn signed_login() -> LoginRequest {
    let signer = kp();
    login::sign_request(
        &signer.signer(),
        "cyphr.me",
        &signer.pg(),
        NOW,
        None,
        Some(&HASH),
    )
    .await
    .expect("sign login")
}

fn with_h(request: &LoginRequest, h: &str) -> LoginRequest {
    let mut r = request.clone();
    r.coz.pay["h"] = Value::String(h.to_string());
    r
}

/// Claim: a login signed over a channel carries `h` as `BLAKE2s:<b64ut>`
/// and parses back to the same bytes; a request whose `h` is bare, labelled
/// otherwise, or malformed is `ChannelMalformed`. The one form that is
/// well-formed yet another digest (last of `refused_forms`) parses, since a
/// digest mismatch is the server's channel check, not the parser's. Red
/// while the request is signed bare and a bare `h` parses.
#[tokio::test]
#[ignore = "RED(labelled-channel-hash): sign_request writes a bare h and parse_request accepts it"]
async fn a_login_channel_claim_is_labelled_and_a_bare_one_is_malformed() {
    let request = signed_login().await;
    for (what, h) in refused_forms() {
        let parsed = login::parse_request(&with_h(&request, &h));
        if what == "other digest is still well formed" {
            assert_eq!(
                parsed.expect("a labelled digest parses").channel(),
                Some(
                    &{
                        let mut o = HASH;
                        o[0] ^= 1;
                        o
                    }[..]
                )
            );
        } else {
            assert_eq!(
                parsed.err(),
                Some(VerifyError::ChannelMalformed),
                "{what} h must be refused"
            );
        }
    }

    assert_eq!(
        request.coz.pay["h"],
        Value::String(labelled(LABEL, &HASH)),
        "the signed claim"
    );
    let parsed = login::parse_request(&request).expect("the labelled request parses");
    assert_eq!(parsed.channel(), Some(&HASH[..]), "the control round-trips");
}

fn statement_with_h(h: Option<&str>) -> Vec<u8> {
    let k = kp();
    let pay = statement_pay(
        k.kp.alg.name(),
        &k.tmb,
        &k.pg(),
        Role::Responder,
        &HASH,
        NOW,
    )
    .expect("pay");
    let pay = match h {
        None => pay,
        Some(h) => {
            let mut v: Value = serde_json::from_slice(&pay).expect("pay json");
            v["h"] = Value::String(h.to_string());
            serde_json::to_vec(&v).expect("pay bytes")
        },
    };
    // `parse` shapes the claims and does not verify the signature.
    assemble_statement(&pay, &[0u8; 64], None).expect("assemble")
}

/// Claim: the bind statement's `h`, as `statement_pay` writes it, is
/// `BLAKE2s:<b64ut>` and its parse is checked against the session's hash by
/// `expect`; a statement whose `h` is bare, labelled otherwise or malformed
/// is `BadBinding` at `parse`. Red while `statement_pay` writes a bare `h`
/// and `parse` accepts one.
#[test]
#[ignore = "RED(labelled-channel-hash): statement_pay writes a bare h and parse accepts it"]
fn a_bind_statement_channel_claim_is_labelled_and_a_bare_one_is_refused() {
    for (what, h) in refused_forms() {
        if what == "other digest is still well formed" {
            continue;
        }
        let r = BindStatement::parse(&statement_with_h(Some(&h)));
        assert!(
            matches!(r, Err(TransportError::BadBinding { .. })),
            "{what} h must be BadBinding, got {:?}",
            r.map(|_| ())
        );
    }

    let bytes = statement_with_h(None);
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        v["pay"]["h"],
        Value::String(labelled(LABEL, &HASH)),
        "the signed claim"
    );
    let parsed = BindStatement::parse(&bytes).expect("the labelled statement parses");
    parsed
        .expect(Role::Responder, &HASH)
        .expect("it verifies against the session's hash");
    let mut other = HASH;
    other[0] ^= 1;
    assert!(
        matches!(
            parsed.expect(Role::Responder, &other),
            Err(TransportError::BadBinding { .. })
        ),
        "another session's hash is refused"
    );
}
