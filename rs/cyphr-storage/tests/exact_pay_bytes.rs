//! The storage engine keeps the pay bytes it was sent and replays from
//! them: a commit signed over pays in written (not key-sorted) member order
//! is stored byte for byte, served back unchanged with the same czds, and
//! a replay from the blobs lands on the same principal roots the commit
//! was admitted at.

#![recursion_limit = "256"]

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::index::MemoryIndexer;

const NOW: i64 = 1_700_400_000;

type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

struct Chain {
    id: PrincipalGenesis,
    genesis: Genesis,
    g: WireBundle,
    /// One commit of two nonces whose pays are written out of key order.
    commit: WireBundle,
}

async fn chain() -> Chain {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys/pool.toml");
    let pool = test_fixtures::Pool::load(&path).expect("pool.toml");
    let golden = pool.get("golden").expect("golden");
    let key_a = pool.get("key_a").expect("key_a").key().expect("key_a");
    let mut p = cyphr::Principal::implicit(golden.key().expect("golden"))
        .await
        .expect("implicit");
    let g =
        test_fixtures::bundle::genesis_bundle(&mut p, golden, std::slice::from_ref(&key_a), NOW)
            .await
            .expect("genesis");
    let id = test_fixtures::bundle::genesis_id(&g).expect("genesis id");
    let prv = Base64UrlUnpadded::decode_vec(golden.prv.as_deref().expect("prv")).expect("prv");
    let pubb = Base64UrlUnpadded::decode_vec(&golden.pub_key).expect("pub");
    let tmb = golden.compute_tmb().expect("tmb");
    let mut scope = p.begin_commit();
    for i in 0u8..2 {
        // `typ` first and `alg` last: the reverse of key order.
        let pay = format!(
            r#"{{"typ":"cyphr.me/cyphr/nonce/create","tmb":"{}","now":{},"id":"SHA-256:{}","alg":"{}"}}"#,
            tmb.to_b64(),
            NOW + 10,
            Base64UrlUnpadded::encode_string(&[i + 1; 32]),
            golden.alg
        );
        let (sig, cad) = coz::sign_json(pay.as_bytes(), &golden.alg, &prv, &pubb).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, &golden.alg).expect("czd");
        scope
            .verify_and_apply(pay.as_bytes(), &sig, czd, None)
            .expect("nonce");
    }
    scope
        .finalize_with_software(
            &golden.software_signer().expect("signer"),
            NOW + 11,
            "cyphr.me",
        )
        .await
        .expect("commit");
    Chain {
        id,
        genesis: Genesis::Disclosed(vec![golden.key().expect("golden"), key_a]),
        g,
        commit: test_fixtures::bundle::last_commit_bundle(&p).expect("bundle"),
    }
}

/// Catches: an engine that key-sorts a pay on ingest, so what it stores,
/// serves and replays is not what was signed. Precondition: the pays sent
/// really are out of key order, so the property is not met by accident.
#[tokio::test]
#[ignore = "RED(exact-pay-bytes): ingest key-sorts each pay, so a commit of written-order pays is \
            refused or stored in another form"]
async fn a_commit_of_unsorted_pays_is_stored_served_and_replayed_unchanged() {
    let c = chain().await;
    let unsorted = c.commit.cozies().any(|coz| {
        let v: serde_json::Value = serde_json::from_slice(coz).expect("coz json");
        let keys: Vec<&String> = v["pay"].as_object().expect("pay").keys().collect();
        keys.windows(2).any(|w| w[0] > w[1])
    });
    assert!(unsorted, "the commit under test holds no unsorted pay");

    let e = Engine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for (what, bundle) in [("genesis", &c.g), ("commit", &c.commit)] {
        let pushed = e
            .submit_commit(&c.id, Some(c.genesis.clone()), bundle)
            .await;
        assert!(pushed.is_ok(), "the {what} was refused: {:?}", pushed.err());
    }

    let served = e.get_patch(&c.id, None, None).await.expect("patch");
    let got: Vec<&[u8]> = served
        .entries
        .iter()
        .flat_map(|en| en.bundle.cozies())
        .collect();
    let sent: Vec<&[u8]> = c.g.cozies().chain(c.commit.cozies()).collect();
    assert_eq!(got.len(), sent.len(), "a coz was dropped or added");
    for (i, (got, sent)) in got.iter().zip(&sent).enumerate() {
        assert_eq!(
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(sent),
            "coz {i} was served in another form than it was sent"
        );
    }

    let tip = e.get_tip(&c.id).await.expect("tip").expect("a tip");
    let roots = e
        .rederive_roots(&c.id)
        .await
        .expect("replay from the blobs");
    assert_eq!(
        roots.pr, tip.pr,
        "a replay from the blobs ends at another PR"
    );
}
