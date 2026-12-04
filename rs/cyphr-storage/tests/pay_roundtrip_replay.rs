//! Ingest and replay agree on the pay bytes: a pay whose text does not
//! survive a parse and re-serialization (a number spelled `1e2`, an escaped
//! `\u003c`, as other JSON writers produce) is admitted as received, so
//! replay from the stored blobs must verify the same bytes and land on the
//! roots the commit was admitted at.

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
    /// One commit of two nonces whose pays do not survive a re-serialization.
    commit: WireBundle,
    /// The same commit as the live principal exports it.
    exported: WireBundle,
    /// The pay texts that were signed.
    pays: Vec<String>,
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
    let mut pays: Vec<String> = Vec::new();
    for i in 0u8..2 {
        // `typ` first and `alg` last: the reverse of key order.
        let pay = format!(
            r#"{{"typ":"cyphr.me/cyphr/nonce/create","tmb":"{}","now":{},"id":"SHA-256:{}","alg":"{}","x":1e2,"s":"a\u003cb"}}"#,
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
        pays.push(pay);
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
        exported: cyphr_storage::export_commits(&p)
            .expect("export")
            .pop()
            .expect("the commit line")
            .bundle(),
        pays,
    }
}

/// Catches: any path that re-serializes a pay from a parsed value, so the
/// bytes it emits are not the bytes that were signed. The live principal
/// applied pays spelled `1e2` and `\u003c`; the commit it serves
/// (`WireBundle::of_commit`) and exports must carry those texts, and a
/// pay admitted as received must still verify when the principal is
/// replayed from the blobs.
#[tokio::test]
async fn a_pay_that_does_not_round_trip_through_json_replays_from_the_blobs() {
    let c = chain().await;
    let text: String = c
        .commit
        .cozies()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    assert!(
        text.contains("1e2") && text.contains("\\u003c"),
        "premise: the commit holds pays that do not round-trip: {text}"
    );
    for pay in &c.pays {
        for (what, bundle) in [("served", &c.commit), ("exported", &c.exported)] {
            assert!(
                bundle
                    .cozies()
                    .any(|b| String::from_utf8_lossy(b).contains(pay.as_str())),
                "the {what} commit lost the signed text of a pay: {pay}"
            );
        }
    }
    let e = Engine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for (what, bundle) in [("genesis", &c.g), ("commit", &c.commit)] {
        let pushed = e
            .submit_commit(&c.id, Some(c.genesis.clone()), bundle)
            .await;
        assert!(pushed.is_ok(), "the {what} was refused: {:?}", pushed.err());
    }
    let tip = e.get_tip(&c.id).await.expect("tip").expect("a tip");
    let roots = e
        .rederive_roots(&c.id)
        .await
        .expect("replay from the blobs");
    assert_eq!(roots.pr, tip.pr);
}
