//! `MemoryBlobStore` tests.

use super::{conformance, *};

/// Backs the `BlobStore` contract (put/get round trip, missing is `None`,
/// presence, idempotent put, full iteration, size cap) for the in-memory
/// backend: every shared function in [`super::conformance`], the bar
/// `FjallBlobStore` is held to as well. Unit: the trait seam is internal;
/// no end-to-end route names a backend-independent contract.
#[tokio::test]
async fn memory_blob_store_passes_the_shared_conformance_suite() {
    conformance::run_all(|cap| {
        let store = MemoryBlobStore::new();
        match cap {
            Some(n) => (store.with_max_blob_size(n), ()),
            None => (store, ()),
        }
    })
    .await;
}

/// Backs I1 (the BLAKE3 content-addressed blob store is the source of
/// truth): `put` returns exactly the BLAKE3 of the bytes and `get` returns
/// them unchanged, for coz-shaped payloads. Unit: the conformance suite
/// does not pin the address function.
#[tokio::test]
async fn integration_coz_bytes_roundtrip() {
    let payloads: &[&[u8]] = &[
        br#"{"alg":"ES256","tag":"dBucR...","pay":{"typ":"key/create"},"sig":"MEU..."}"#,
        br#"{"alg":"ES256","tag":"xKzWq...","pay":{"typ":"key/revoke","id":"dBucR..."},"sig":"MEY..."}"#,
        br#"{"alg":"Ed25519","tag":"aBcDe...","pay":{"typ":"cyphr/action","act":"set","path":"/profile/name","val":"Alice"},"sig":"abc123..."}"#,
    ];

    let mem = MemoryBlobStore::new();

    for payload in payloads {
        let expected_hash = Blake3Hash::from_bytes(*blake3::hash(payload).as_bytes());

        let mh = mem.put(payload).await.expect("mem put");
        assert_eq!(mh, expected_hash);
        let got = mem.get(&mh).await.expect("mem get").expect("mem missing");
        assert_eq!(&got, *payload, "mem round-trip mismatch");
    }

    let mem_count = mem.iter().await.expect("mem iter").count();
    assert_eq!(mem_count, payloads.len());
}
