//! Ingest and replay agree on the pay bytes: a pay whose text does not
//! survive a parse and re-serialization (a number spelled `1e2`, an escaped
//! `\u003c`, as other JSON writers produce) is admitted as received, so
//! replay from the stored blobs must verify the same bytes and land on the
//! roots the commit was admitted at.

#![recursion_limit = "256"]

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::proof::{Anchor, Claim, verify};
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
    /// The data action the live principal recorded, as it exports it.
    action: WireBundle,
    /// The pay texts that were signed, the data action's last.
    pays: Vec<String>,
    /// The live principal, which serves and proves the commit.
    principal: cyphr::Principal,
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
    let pay = format!(
        r#"{{"typ":"cyphr.me/app/post/create","tmb":"{}","now":{},"alg":"{}","x":1e2,"msg":"a\u003cb"}}"#,
        tmb.to_b64(),
        NOW + 12,
        golden.alg
    );
    let (sig, cad) = coz::sign_json(pay.as_bytes(), &golden.alg, &prv, &pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &golden.alg).expect("czd");
    p.verify_and_record_action(pay.as_bytes(), &sig, czd)
        .await
        .expect("data action");
    pays.push(pay);
    let lines = cyphr_storage::export_commits(&p).expect("export");
    let line_with = |has: fn(&cyphr_storage::CommitEntry) -> bool| {
        lines
            .iter()
            .rev()
            .find(|l| has(l))
            .expect("an exported line")
            .bundle()
    };
    Chain {
        id,
        genesis: Genesis::Disclosed(vec![golden.key().expect("golden"), key_a]),
        g,
        commit: test_fixtures::bundle::last_commit_bundle(&p).expect("bundle"),
        exported: line_with(|l| !l.txs.is_empty()),
        action: line_with(|l| !l.actions.is_empty()),
        pays,
        principal: p,
    }
}

/// Catches: any path that re-serializes a pay from a parsed value, so the
/// bytes it emits are not the bytes that were signed. The live principal
/// applied two nonces and a data action whose pays are spelled `1e2` and
/// `\u003c`; the commit it serves (`WireBundle::of_commit`), the lines it
/// exports, and the certificate that proves the commit must each carry
/// those texts, the certificate must verify, and pays admitted as received
/// must still verify when the principal is replayed from the blobs.
#[tokio::test]
async fn a_pay_that_does_not_round_trip_through_json_replays_from_the_blobs() {
    let c = chain().await;
    let (nonces, action) = c.pays.split_at(2);
    for pay in nonces {
        for (what, bundle) in [("served", &c.commit), ("exported", &c.exported)] {
            assert!(
                bundle
                    .cozies()
                    .any(|b| String::from_utf8_lossy(b).contains(pay.as_str())),
                "the {what} commit lost the signed text of a pay: {pay}"
            );
        }
    }
    assert!(
        c.action
            .cozies()
            .any(|b| String::from_utf8_lossy(b).contains(action[0].as_str())),
        "the exported action lost the signed text of its pay"
    );
    // Proving the genesis commit shows its neighbour, the commit under
    // test, as the coz bytes the prover read from the live principal.
    let claim = Claim::Member {
        index: 0,
        commit: c.g.clone().try_into().expect("a commit"),
    };
    let cert = c.principal.prove(2, &claim).await.expect("prove");
    verify(&Anchor::of_chain(c.principal.state()), &cert, 2, &claim)
        .expect("the certificate verifies");
    let proof = serde_json::to_value(&cert).expect("a certificate serializes");
    let shown: Vec<String> = proof["bounds"]
        .as_array()
        .expect("bounds")
        .iter()
        .flat_map(|end| end["txs"].as_array().into_iter().flatten())
        .flat_map(|tx| tx.as_array().into_iter().flatten())
        .map(|coz| {
            let bytes =
                Base64UrlUnpadded::decode_vec(coz.as_str().expect("coz text")).expect("coz bytes");
            String::from_utf8(bytes).expect("utf8")
        })
        .collect();
    for pay in nonces {
        assert!(
            shown.iter().any(|coz| coz.contains(pay.as_str())),
            "the proof lost the signed text of a pay: {pay}"
        );
    }
    let e = Engine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for (what, bundle) in [
        ("genesis", &c.g),
        ("commit", &c.commit),
        ("action", &c.action),
    ] {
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
