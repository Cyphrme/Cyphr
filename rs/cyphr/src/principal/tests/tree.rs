//! Genesis establishment over a disk-backed store.

use super::*;

/// Apply the `key/create` of the genesis key `signer`, then of each of
/// `others`, all signed by `signer`; a `principal/create` requires the
/// first (SPEC 5.1 step 1, 7.7 Example 1).
fn create_genesis_keys<S: eml::Storage>(
    principal: &mut Principal<S>,
    signer: &Key,
    others: &[Key],
    czd_byte: u8,
) {
    use coz::Czd;

    use crate::parsed_coz::{CozKind, ParsedCoz, VerifiedCoz};

    let keys = std::iter::once(signer).chain(others).cloned();
    for (i, key) in keys.enumerate() {
        let cz = ParsedCoz {
            kind: CozKind::KeyCreate {
                id: key.tmb().clone(),
            },
            signer: signer.tmb().clone(),
            now: 2000,
            czd: Czd::from_bytes(vec![czd_byte.wrapping_add(1 + i as u8); 32]),
            hash_alg: crate::state::HashAlg::Sha256,
            arrow: None,
            raw: dummy_coz_json(),
        };
        principal
            .state_mut()
            .apply_verified_internal(
                VerifiedCoz::from_transaction_unsafe(cz, Some(key)),
                crate::principal::Arrival::Submitted,
            )
            .unwrap();
    }
}

/// Build a genesis `principal/create` coz for `key`, signed against the
/// `id` the given principal's state names — the minimal mutation that
/// drives `establish_pg`'s Nascent → Established transition.
fn make_principal_create_tx<S: eml::Storage>(
    principal: &Principal<S>,
    key: &Key,
    czd_byte: u8,
) -> crate::parsed_coz::ParsedCoz {
    use coz::Czd;

    use crate::parsed_coz::{CozKind, ParsedCoz};

    ParsedCoz {
        kind: CozKind::PrincipalCreate {
            id: crate::state::AuthRoot(principal.genesis_pr().expect("genesis PR").0),
        },
        signer: key.tmb().clone(),
        now: 2000,
        czd: Czd::from_bytes(vec![czd_byte; 32]),
        hash_alg: crate::state::HashAlg::Sha256,
        arrow: None,
        raw: dummy_coz_json(),
    }
}

/// `establish_pg` (reached via a `principal/create` coz) must work for
/// `Principal<storage_fjall::FjallStorage>` — a storage backend with no `Default` impl — without
/// requiring `S: Default` and without a fake/panicking `Default` on `FjallStorage`.
/// PG must be set exactly once, and byte-identical to what the same
/// operations produce under `Principal<eml::MemoryStorage>`.
// Why a unit test: the second `principal/create` within the genesis commit
// (refused as `GenesisIncomplete`) is only reachable through the unverified
// apply path; no signed scenario can place two in one commit.
/// Invariant guarded: a principal's PG is the same whatever its storage
/// backend, and is set once. Cross-backend equality has no type encoding.
#[tokio::test]
async fn establish_pg_works_for_disk_backed_storage() {
    use crate::parsed_coz::VerifiedCoz;

    let key = make_test_key(0x11);

    // Disk-backed principal.
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = storage_fjall::FjallStorage::open(dir.path()).expect("open fjall storage");
    let mut disk_principal = Principal::open(key.clone(), storage).await.unwrap();
    assert!(
        disk_principal.pg().is_none(),
        "PG must be absent before principal/create"
    );

    create_genesis_keys(&mut disk_principal, &key, &[], 0x10);
    let cz = make_principal_create_tx(&disk_principal, &key, 0x44);
    let vtx = VerifiedCoz::from_transaction_unsafe(cz, None);
    disk_principal
        .state_mut()
        .apply_verified_internal(vtx, crate::principal::Arrival::Submitted)
        .unwrap();
    let pg_disk = disk_principal
        .pg()
        .expect("establish_pg must set PG for a disk-backed Principal")
        .clone();

    // The equivalent in-memory principal, driven through the identical
    // sequence of operations.
    let mut mem_principal = Principal::implicit(key.clone()).await.unwrap();
    create_genesis_keys(&mut mem_principal, &key, &[], 0x10);
    let mem_cz = make_principal_create_tx(&mem_principal, &key, 0x44);
    let mem_vtx = VerifiedCoz::from_transaction_unsafe(mem_cz, None);
    mem_principal
        .state_mut()
        .apply_verified_internal(mem_vtx, crate::principal::Arrival::Submitted)
        .unwrap();
    let pg_mem = mem_principal
        .pg()
        .expect("establish_pg must set PG for an in-memory Principal")
        .clone();

    assert_eq!(
        pg_disk.as_multihash(),
        pg_mem.as_multihash(),
        "PG must be byte-identical between a disk-backed and an in-memory storage backend"
    );

    // PG is set exactly once: a second principal/create must fail, not
    // silently re-establish or panic. In the same genesis commit nothing
    // but the commit/create may follow the first (SPEC 5.1 steps 3-4).
    let second_cz = make_principal_create_tx(&disk_principal, &key, 0x55);
    let second_vtx = VerifiedCoz::from_transaction_unsafe(second_cz, None);
    let result = disk_principal
        .state_mut()
        .apply_verified_internal(second_vtx, crate::principal::Arrival::Submitted);
    assert!(
        matches!(result, Err(Error::GenesisIncomplete)),
        "a second principal/create must fail — PG is already established"
    );
}
