//! An imported exchange file is replay, never trust, and the signature is
//! the gate: a commit whose coz has an invalid signature, a signature by a
//! key the chain never held, or a pay changed after signing is refused and
//! nothing of it is believed. The bundles are built from a real record's
//! export and altered through typed fields and the library's own signer,
//! so the tests do not depend on the coz's wire spelling.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::{Anchor, ExchangeBundle, PeerStanding, Record, import_bundle, verify_patch_body};
use gossip::{MemPins, rig_clock};
use serde_json::Value;

const T0: i64 = 1_700_000_000;

/// The altered coz bytes: `bytes` parsed as a coz, edited by `edit`, and
/// written back.
fn edited(bytes: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut coz: Value = serde_json::from_slice(bytes).expect("a coz");
    edit(&mut coz);
    serde_json::to_vec(&coz).expect("coz json")
}

/// A sender that holds genesis plus one `key/create` introducing `k1`, its
/// export, and a receiver that holds only genesis.
async fn exported(g: &Kp, k1: &Kp) -> (ExchangeBundle, Record) {
    let mut chain = Chain::new(g).await;
    let c1 = chain.commit(k1, T0 + 100).await;
    let anchor = || Anchor::GenesisKey(g.key().with_first_seen(T0));
    let full = verify_patch_body(&chain.patch(&[c1]), &g.pg(), None).expect("the patch verifies");
    let sender = Record::from_entries(&g.pg(), anchor(), rig_clock, &full.entries, &full.actions)
        .await
        .expect("the chain replays");
    let bundle = ExchangeBundle::export(&sender, &[], Vec::new());
    let bare = verify_patch_body(&chain.patch(&[]), &g.pg(), None).expect("genesis verifies");
    let receiver = Record::from_entries(&g.pg(), anchor(), rig_clock, &bare.entries, &bare.actions)
        .await
        .expect("genesis replays");
    (bundle, receiver)
}

/// The closing `commit/create` coz of the bundle's last commit: nothing
/// after it in a one-commit chain restates its digest, so its signature is
/// the only gate it passes.
fn introducing(bundle: &mut ExchangeBundle) -> &mut Vec<u8> {
    let commit = bundle.chains[0].commits.last_mut().expect("a commit");
    commit
        .txs
        .last_mut()
        .and_then(|tx| tx.last_mut())
        .expect("the closing coz")
}

/// Import `bundle` into `receiver` and say whether anything of it was
/// believed: whether the peer outcome failed, the tip it reached, and
/// whether `k1` is authorized.
async fn believed(bundle: &ExchangeBundle, receiver: &mut Record, k1: &Kp) -> (bool, usize, bool) {
    let report = import_bundle(receiver, bundle, &MemPins::default())
        .await
        .expect("the store works");
    let failed = report
        .peers
        .iter()
        .all(|p| matches!(p.standing, PeerStanding::Failed(_)));
    let commits = receiver.tip().expect("a tip").commits;
    (failed, commits, receiver.authorizes(&k1.tmb, rig_clock()))
}

/// Control: the same bundle, its coz re-written unchanged through the
/// editing helper, is imported and believed, so a refusal below is the
/// alteration's.
#[tokio::test]
async fn the_unaltered_bundle_is_imported() {
    let (g, k1) = (Kp::generate(), Kp::generate());
    let (mut bundle, mut receiver) = exported(&g, &k1).await;
    let coz = introducing(&mut bundle);
    *coz = edited(coz, |_| {});
    let (failed, commits, authorized) = believed(&bundle, &mut receiver, &k1).await;
    assert!(!failed, "an unaltered bundle imports");
    assert_eq!(commits, 2);
    assert!(authorized, "the introduced key is believed");
}

/// Claim: a commit coz that decodes but whose signature is invalid is
/// refused at the signature, and nothing of the bundle is believed.
///
/// Pin for the signature check on an imported coz: green today, red if that
/// check always passes.
#[tokio::test]
async fn a_bundle_with_an_invalid_signature_is_refused() {
    let (g, k1) = (Kp::generate(), Kp::generate());
    let (mut bundle, mut receiver) = exported(&g, &k1).await;
    let coz = introducing(&mut bundle);
    *coz = edited(coz, |c| {
        let mut sig = Base64UrlUnpadded::decode_vec(c["sig"].as_str().expect("sig")).expect("b64");
        sig[0] ^= 1;
        c["sig"] = Base64UrlUnpadded::encode_string(&sig).into();
    });
    let (failed, commits, authorized) = believed(&bundle, &mut receiver, &k1).await;
    assert!(failed, "an invalid signature is refused");
    assert_eq!(commits, 1, "nothing of it is held");
    assert!(!authorized, "the introduced key is not believed");
}

/// Claim: a commit coz correctly signed by a key the chain never held is
/// refused, and nothing is believed.
///
/// Pin for the signer-is-a-chain-key check on an imported coz.
#[tokio::test]
async fn a_bundle_signed_by_a_stranger_is_refused() {
    let (g, k1, stranger) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (mut bundle, mut receiver) = exported(&g, &k1).await;
    let coz = introducing(&mut bundle);
    *coz = edited(coz, |c| {
        let pay = c["pay"].as_object_mut().expect("pay");
        pay.insert("tmb".to_owned(), stranger.tmb.to_b64().into());
        pay.sort_keys();
        let pay = serde_json::to_vec(&c["pay"]).expect("pay json");
        let (sig, _) = coz::sign_json(&pay, stranger.alg.as_str(), stranger.prv(), &stranger.pubb)
            .expect("sign");
        c["sig"] = Base64UrlUnpadded::encode_string(&sig).into();
    });
    let (failed, commits, authorized) = believed(&bundle, &mut receiver, &k1).await;
    assert!(failed, "a stranger's signature is refused");
    assert_eq!(commits, 1, "nothing of it is held");
    assert!(!authorized, "the introduced key is not believed");
}

/// Claim: a coz whose pay changed after it was signed (the signature kept)
/// is refused, and nothing is believed.
///
/// Pin for the signature check over the pay actually presented.
#[tokio::test]
async fn a_bundle_altered_after_signing_is_refused() {
    let (g, k1) = (Kp::generate(), Kp::generate());
    let (mut bundle, mut receiver) = exported(&g, &k1).await;
    let coz = introducing(&mut bundle);
    *coz = edited(coz, |c| {
        let now = c["pay"]["now"].as_i64().expect("now");
        c["pay"]["now"] = (now + 1).into();
    });
    let (failed, commits, authorized) = believed(&bundle, &mut receiver, &k1).await;
    assert!(failed, "an altered pay is refused");
    assert_eq!(commits, 1, "nothing of it is held");
    assert!(!authorized, "the introduced key is not believed");
}
