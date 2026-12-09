//! Only canonical signed cozes are stored, one address each.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::engine::EngineError;
use test_fixtures::PushWire as _;

use crate::support::{
    Engine, MANIFEST_KIND, engine, fake_pg, forged, genesis_of, load_golden, principals, raw_blobs,
    wire,
};

/// The stored bytes of every blob a submit reports.
async fn stored_blobs(e: &Engine, hashes: &[Blake3Hash]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for h in hashes {
        let bytes = cyphr_storage::blob::BlobStore::get(e.blob_store(), h)
            .await
            .unwrap()
            .expect("reported blob is stored");
        out.push(serde_json::from_slice(&bytes).expect("stored blob is JSON"));
    }
    out
}

/// The first honest commit of the attacker fixture, with `extra` members
/// added to every coz.
fn with_extras(extra: &[(&str, serde_json::Value)]) -> Vec<Vec<u8>> {
    with_extras_on(usize::MAX, extra)
}

/// [`with_extras`] on the first `n` cozes only (a coz's own `cad`/`czd`
/// cannot be reused on another coz).
fn with_extras_on(n: usize, extra: &[(&str, serde_json::Value)]) -> Vec<Vec<u8>> {
    let fx = load_golden("mutations", "transaction_sequence_replay");
    raw_blobs(&fx["commits"][0])
        .into_iter()
        .enumerate()
        .map(|(i, mut b)| {
            for (k, v) in extra.iter().filter(|_| i < n) {
                b.as_object_mut().unwrap().insert((*k).into(), v.clone());
            }
            serde_json::to_vec(&b).unwrap()
        })
        .collect()
}

async fn submit_reporting(e: &Engine, blobs: &[Vec<u8>]) -> Result<Vec<Blake3Hash>, EngineError> {
    let fx = load_golden("mutations", "transaction_sequence_replay");
    let (g, id) = genesis_of(&fx);
    e.push_wire(&id, Some(g), &wire(blobs))
        .await
        .map(|r| r.blob_hashes().to_vec())
}

/// Claim: the store holds the canonical coz the signature
/// covers: unsigned extra top-level members (here `kind`, `commit`, and a
/// harmless `typ`) are not stored, while `pay` and `sig` are (key material
/// travels in the bundle's `keys`, never on a coz). Turns red if: any
/// unsigned extra is persisted.
#[tokio::test]
async fn canonical_unsigned_extras_are_not_stored() {
    let e = engine();
    let blobs = with_extras(&[
        ("kind", MANIFEST_KIND.into()),
        (
            "commit",
            serde_json::to_value(forged(&fake_pg(0x51), 0, 0x50)).unwrap(),
        ),
        ("typ", "cyphr.me/cyphr/key/create".into()),
    ]);
    let hashes = submit_reporting(&e, &blobs)
        .await
        .expect("extras tolerated");
    for stored in stored_blobs(&e, &hashes).await {
        let members: Vec<_> = stored.as_object().unwrap().keys().cloned().collect();
        assert!(
            members.iter().all(|m| ["pay", "sig"].contains(&m.as_str())),
            "stored members: {members:?}"
        );
        assert!(stored.get("pay").is_some() && stored.get("sig").is_some());
    }
}

/// Claim: one signed coz has one blob address, whatever
/// unsigned members or pay member order the submitter used. Turns red if:
/// two spellings of one signed coz hash differently.
#[tokio::test]
async fn canonical_one_address_per_signed_coz() {
    let plain = submit_reporting(&engine(), &with_extras(&[]))
        .await
        .unwrap();
    let noisy = submit_reporting(
        &engine(),
        &with_extras(&[("typ", "x".into()), ("zzz", serde_json::json!([1, 2]))]),
    )
    .await
    .unwrap();
    assert_eq!(plain, noisy, "extras changed the blob address");
}

/// Claim: a present `czd` or `cad` is recomputed and a mismatch
/// is refused (Coz: recalculatable members), while a correct one is
/// accepted and not stored. Turns red if: a wrong value is accepted, or a
/// correct one is stored.
#[tokio::test]
async fn canonical_mismatched_cad_or_czd_is_refused() {
    let fx = load_golden("mutations", "transaction_sequence_replay");
    let coz = &raw_blobs(&fx["commits"][0])[0];
    let mut pay = coz["pay"].clone();
    // Sorted member order is the canonical pay (what the engine signs
    // over); serde_json's map is ordered.
    pay.as_object_mut().unwrap().sort_keys();
    let pay_bytes = serde_json::to_vec(&pay).unwrap();
    let alg = pay["alg"].as_str().unwrap();
    let sig = Base64UrlUnpadded::decode_vec(coz["sig"].as_str().unwrap()).unwrap();
    let cad = coz::canonical_hash_for_alg(&pay_bytes, alg, None).unwrap();
    let czd = coz::czd_for_alg(&cad, &sig, alg).unwrap();
    let wrong = Base64UrlUnpadded::encode_string(&[7u8; 32]);

    for (name, bad) in [("czd", &wrong), ("cad", &wrong)] {
        let e = engine();
        let r = submit_reporting(&e, &with_extras_on(1, &[(name, bad.clone().into())])).await;
        assert!(r.is_err(), "wrong {name} accepted");
        assert!(principals(&e).await.is_empty(), "wrong {name} left state");
    }

    let e = engine();
    let hashes = submit_reporting(
        &e,
        &with_extras_on(
            1,
            &[("czd", czd.to_b64().into()), ("cad", cad.to_b64().into())],
        ),
    )
    .await
    .expect("correct recalculatable members are accepted");
    for stored in stored_blobs(&e, &hashes).await {
        assert!(stored.get("czd").is_none() && stored.get("cad").is_none());
    }
}
