//! A `/patch` body is a container of typed members, each held to its
//! shape: a served entry's `sequence` is required and is its position, an
//! Error patch names exactly one canonical branch, and a member the
//! container does not define is refused (never one inside a coz, which
//! carries its own rule). Nothing here is a defect the old reader noticed:
//! it read a missing `sequence` as 0, took the first of two canonical
//! branches, and ignored unknown members.

mod common;

use common::*;
use cyphr_net::{PatchFailure, PeerChain, PeerFailure, verify_patch_body};
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;

/// A patch of genesis and one commit, as the server serves it, and the
/// pg it is for.
async fn patch() -> (Value, cyphr::PrincipalGenesis, Kp) {
    let g = Kp::generate();
    let mut peer = Chain::new(&g).await;
    let commit = peer.commit(&Kp::generate(), T + 100).await;
    let body = serde_json::from_slice(&patch_body(&[peer.genesis_commit.clone(), commit]))
        .expect("patch json");
    (body, peer.pg(), g)
}

async fn follow(body: &Value, pg: &cyphr::PrincipalGenesis, g: &Kp) -> Result<(), PeerFailure> {
    let pipe = Pipe::new(serde_json::to_vec(body).expect("json"));
    let mut held = PeerChain::pin(pg, g.key().with_first_seen(T)).await;
    held.follow(&pipe).await.map(|_| ())
}

/// The body as an Error patch: the common chain is genesis, the fork is
/// at 1, and each of `canonical` marks a branch (one commit each).
fn forked(body: &Value, canonical: [bool; 2]) -> Value {
    let mut body = body.clone();
    let entry = body["payload"]["entries"][1].clone();
    body["payload"]["entries"] = json!([body["payload"]["entries"][0].clone()]);
    body["payload"]["fork_point"] = json!({ "height": 1, "pre": digest(1) });
    body["payload"]["branches"] =
        json!(canonical.map(|c| json!({ "head": digest(2), "canonical": c, "entries": [entry] })));
    body
}

/// Claim: the container members a peer sends are the members the format
/// defines. An entry's missing or misplaced `sequence`, a second canonical
/// branch, and an unknown member of the body, the payload or an entry are
/// each refused, as the entry defect or `MalformedResponse` they are; the
/// same patch without the defect is read.
///
/// Turns red if: a missing `sequence` reads as 0, an entry's `sequence`
/// is taken on trust over its position, the first of two canonical
/// branches is taken, or a stray member is ignored.
#[tokio::test]
async fn a_patch_body_holds_each_member_to_its_shape() {
    let (body, pg, g) = patch().await;
    follow(&body, &pg, &g)
        .await
        .expect("control: the plain patch follows");
    verify_patch_body(
        &serde_json::to_vec(&forked(&body, [true, false])).unwrap(),
        &pg,
        None,
    )
    .expect("control: one canonical branch is read");

    type Edit = fn(&mut Value);
    let entry_rows: [(&str, Edit); 3] = [
        ("a missing sequence", |b| {
            b["payload"]["entries"][1]
                .as_object_mut()
                .unwrap()
                .remove("sequence");
        }),
        ("a sequence that is not the position", |b| {
            b["payload"]["entries"][1]["sequence"] = 7.into();
        }),
        ("an unknown member of an entry", |b| {
            b["payload"]["entries"][1]["extra"] = 1.into();
        }),
    ];
    let mut accepted = Vec::new();
    for (what, edit) in entry_rows {
        let mut bad = body.clone();
        edit(&mut bad);
        let got = follow(&bad, &pg, &g).await.map(|()| "followed");
        if !matches!(got, Err(PeerFailure::Entry { index: 1, .. })) {
            accepted.push(format!("{what}: not an entry defect at 1: {got:?}"));
        }
    }

    let container_rows: [(&str, Value); 4] = [
        ("an unknown member of the payload", {
            let mut b = body.clone();
            b["payload"]["extra"] = 1.into();
            b
        }),
        ("an unknown member of the body", {
            let mut b = body.clone();
            b["extra"] = 1.into();
            b
        }),
        ("two canonical branches", forked(&body, [true, true])),
        ("no canonical branch", forked(&body, [false, false])),
    ];
    for (what, bad) in container_rows {
        let got = verify_patch_body(&serde_json::to_vec(&bad).unwrap(), &pg, None).map(|_| "read");
        if !matches!(got, Err(PatchFailure::MalformedResponse(_))) {
            accepted.push(format!("{what}: not a malformed response: {got:?}"));
        }
    }
    // Every row is reported, not just the first.
    assert!(accepted.is_empty(), "{accepted:#?}");
}
