//! Integration tests consuming golden fixtures from tests/golden/.
//!
//! Each test loads a golden JSON file, creates a Principal from the
//! genesis keys, applies Coz message(s), and verifies expected state.

use std::fs;
use std::path::PathBuf;

use cyphr::key::Key;
use cyphr::{Principal, StateDigest};
use test_fixtures::{Golden, GoldenExpected, GoldenPeer, Pool, PoolKey};

// ============================================================================
// Test helpers
// ============================================================================

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("should have rs/ parent")
        .parent()
        .expect("should have repo root parent")
        .join("tests")
}

fn golden_dir() -> PathBuf {
    tests_dir().join("golden")
}

/// Parse hash algorithm name from string (e.g., "SHA-256" -> HashAlg::Sha256).
fn parse_hash_alg(s: &str) -> Option<coz::HashAlg> {
    match s {
        "SHA-256" => Some(coz::HashAlg::Sha256),
        "SHA-384" => Some(coz::HashAlg::Sha384),
        "SHA-512" => Some(coz::HashAlg::Sha512),
        _ => None,
    }
}

/// Parse algorithm-prefixed digest string (e.g., "SHA-256:abc123..." -> ("SHA-256", "abc123...")).
fn parse_alg_digest(s: &str) -> Option<(String, String)> {
    let (alg, digest) = s.split_once(':')?;

    Some((alg.to_string(), digest.to_string()))
}

/// Convert a pool key to a domain key. An unsupported algorithm or key
/// material the checked `Key` constructor refuses is the genesis error the
/// vector may declare.
fn try_pool_key_to_domain(pk: &PoolKey) -> Result<Key, cyphr::error::Error> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    let unsupported = || cyphr::error::Error::UnsupportedAlgorithm(pk.alg.clone());
    let pub_bytes = Base64UrlUnpadded::decode_vec(&pk.pub_key).map_err(|_| unsupported())?;
    let tmb = pk.compute_tmb().map_err(|_| unsupported())?;

    Key::new(pk.alg.clone(), tmb, pub_bytes)
}

fn verify_expected(principal: &Principal, expected: &GoldenExpected, test_name: &str) {
    // SPEC 3.7.5 / 4.6.3 `txs_order`: the TX of each transaction of the
    // last commit, TX = MR(czd0, czd1?, ...), in the stated algorithm.
    if let Some(order) = &expected.txs_order {
        let commit = principal
            .commits()
            .last()
            .unwrap_or_else(|| panic!("{test_name}: txs_order but no commit"));
        let actual: Vec<String> = commit
            .transactions()
            .zip(order)
            .map(|(tx, stated)| {
                let (alg, _) = parse_alg_digest(stated).expect("tagged TX");
                let alg = parse_hash_alg(&alg).expect("TX algorithm");
                let id = tx.id(&[alg]).expect("TX");
                cyphr::state::TaggedDigest::new(alg, id.get(alg).expect("variant").to_vec())
                    .expect("tagged")
                    .to_string()
            })
            .collect();
        assert_eq!(
            commit.transactions().count(),
            order.len(),
            "{test_name}: txs_order length"
        );
        assert_eq!(&actual, order, "{test_name}: txs_order mismatch");
    }

    if let Some(count) = expected.key_count {
        assert_eq!(
            principal.active_key_count(),
            count,
            "{}: key_count mismatch",
            test_name
        );
    }

    if let Some(level) = expected.level {
        assert_eq!(
            principal.level() as u8,
            level,
            "{}: level mismatch",
            test_name
        );
    }

    if let Some(deleted) = expected.deleted {
        assert_eq!(
            principal.is_deleted(),
            deleted,
            "{}: deleted mismatch",
            test_name
        );
    }

    if let Some(frozen) = expected.frozen {
        assert_eq!(
            principal.is_frozen(),
            frozen,
            "{}: frozen mismatch",
            test_name
        );
    }

    // `null` in the vector is a root the principal must not have (a Dead
    // principal has no KR or AR, SPEC 3.7); a string is compared by digest.
    match &expected.kr {
        Some(Some(ks)) => {
            let (alg, expected_digest) = parse_alg_digest(ks).unwrap_or_else(|| {
                panic!("{}: invalid ks format (expected alg:digest)", test_name)
            });
            let hash_alg = parse_hash_alg(&alg)
                .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
            let actual_ks = principal
                .key_root()
                .and_then(|k| k.get(hash_alg))
                .map(|b| {
                    use coz::base64ct::{Base64UrlUnpadded, Encoding};
                    Base64UrlUnpadded::encode_string(b)
                })
                .unwrap_or_default();
            assert_eq!(actual_ks, expected_digest, "{}: ks mismatch", test_name);
        },
        Some(None) => assert!(
            principal.key_root().is_none(),
            "{}: expected no KR",
            test_name
        ),
        None => {},
    }

    match &expected.auth_root {
        Some(Some(auth_root)) => {
            use coz::base64ct::{Base64UrlUnpadded, Encoding};
            let (alg, expected_digest) = parse_alg_digest(auth_root).unwrap_or_else(|| {
                panic!("{}: invalid as format (expected alg:digest)", test_name)
            });
            let hash_alg = parse_hash_alg(&alg)
                .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
            let actual_as = principal
                .auth_root()
                .and_then(|a| a.get(hash_alg))
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(actual_as, expected_digest, "{}: as mismatch", test_name);
        },
        Some(None) => assert!(
            principal.auth_root().is_none(),
            "{}: expected no AR",
            test_name
        ),
        None => {},
    }

    if let Some(ref pr) = expected.pr {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        // Parse alg:digest format
        let (alg, expected_digest) = parse_alg_digest(pr)
            .unwrap_or_else(|| panic!("{}: invalid pr format (expected alg:digest)", test_name));
        let hash_alg = parse_hash_alg(&alg)
            .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
        let actual_pr = principal
            .pr()
            .get(hash_alg)
            .map(Base64UrlUnpadded::encode_string)
            .unwrap_or_default();
        assert_eq!(actual_pr, expected_digest, "{}: pr mismatch", test_name);
    }

    if let Some(ref cr) = expected.cr {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        // Parse alg:digest format
        let (alg, expected_digest) = parse_alg_digest(cr)
            .unwrap_or_else(|| panic!("{}: invalid cr format (expected alg:digest)", test_name));
        let hash_alg = parse_hash_alg(&alg)
            .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
        let actual_cr = principal
            .cr()
            .and_then(|cr_val| cr_val.get(hash_alg))
            .map(Base64UrlUnpadded::encode_string)
            .unwrap_or_default();
        assert_eq!(actual_cr, expected_digest, "{}: cr mismatch", test_name);
    }

    match &expected.sr {
        Some(Some(sr)) => {
            use coz::base64ct::{Base64UrlUnpadded, Encoding};
            let (alg, expected_digest) = parse_alg_digest(sr).unwrap_or_else(|| {
                panic!("{}: invalid sr format (expected alg:digest)", test_name)
            });
            let hash_alg = parse_hash_alg(&alg)
                .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
            let actual_sr = principal
                .sr()
                .and_then(|sr_val| sr_val.get(hash_alg))
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(actual_sr, expected_digest, "{}: sr mismatch", test_name);
        },
        Some(None) => assert!(principal.sr().is_none(), "{}: expected no SR", test_name),
        None => {},
    }

    if let Some(ref pg) = expected.pg {
        // Skip empty PG or non-prefixed format (implicit genesis uses raw thumbprint)
        if !pg.is_empty()
            && let Some((alg, expected_digest)) = parse_alg_digest(pg)
        {
            use coz::base64ct::{Base64UrlUnpadded, Encoding};
            let hash_alg = parse_hash_alg(&alg)
                .unwrap_or_else(|| panic!("{}: unknown hash algorithm {}", test_name, alg));
            let actual_pg = principal
                .pg()
                .and_then(|pg_val| pg_val.get(hash_alg))
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(actual_pg, expected_digest, "{}: pg mismatch", test_name);
        }
        // If no ':' in pg, it's a raw thumbprint format - skip alg:digest verification
    }

    if let Some(ref ds) = expected.dr {
        let principal_ds = principal
            .data_root()
            .and_then(|d| d.0.first_variant().ok())
            .map(|bytes| {
                use coz::base64ct::{Base64UrlUnpadded, Encoding};
                Base64UrlUnpadded::encode_string(bytes)
            })
            .unwrap_or_else(|| "<no ds>".to_string());
        assert_eq!(principal_ds, *ds, "{}: ds mismatch", test_name);
    }

    // Verify per-algorithm multihash variants (SPEC §14 cross-implementation parity)
    if let Some(ref mh_ks) = expected.multihash_kr {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        for (alg_name, expected_digest) in mh_ks {
            let hash_alg = parse_hash_alg(alg_name)
                .unwrap_or_else(|| panic!("{}: invalid hash algorithm {}", test_name, alg_name));
            let actual = principal
                .key_root()
                .and_then(|k| k.get(hash_alg))
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(
                actual, *expected_digest,
                "{}: multihash_ks[{}] mismatch",
                test_name, alg_name
            );
        }
    }

    if let Some(ref mh_as) = expected.multihash_ar {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        for (alg_name, expected_digest) in mh_as {
            let hash_alg = parse_hash_alg(alg_name)
                .unwrap_or_else(|| panic!("{}: invalid hash algorithm {}", test_name, alg_name));
            let actual = principal
                .auth_root()
                .and_then(|a| a.get(hash_alg))
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(
                actual, *expected_digest,
                "{}: multihash_as[{}] mismatch",
                test_name, alg_name
            );
        }
    }

    if let Some(ref mh_pr) = expected.multihash_pr {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        for (alg_name, expected_digest) in mh_pr {
            let hash_alg = parse_hash_alg(alg_name)
                .unwrap_or_else(|| panic!("{}: invalid hash algorithm {}", test_name, alg_name));
            let actual = principal
                .pr()
                .get(hash_alg)
                .map(Base64UrlUnpadded::encode_string)
                .unwrap_or_default();
            assert_eq!(
                actual, *expected_digest,
                "{}: multihash_pr[{}] mismatch",
                test_name, alg_name
            );
        }
    }
}

/// Resolve formal constraint tags (e.g., "[no-revoke-non-self]") to native error codes.
///
/// Allows TOML tests to use constraint tags from the machine spec directly.
/// If the input is not a bracketed tag, it passes through unchanged.
fn resolve_constraint_tag(expected: &str) -> &str {
    match expected {
        // Transactions
        "[create-uniqueness]" => "DuplicateKey",
        "[no-unauthorized-transaction]" => "UnknownKey",
        "[revoke-self-signed]" => "MalformedPayload",
        "[no-revoke-non-self]" => "MalformedPayload",
        // What a Dead principal answers: its revoked key signs nothing.
        "[no-self-revoke-recovery]" => "KeyRevoked",
        // Structural constraints
        "[commit-one-or-more]" => "EmptyCommit",
        "[no-empty-mr]" => "EmptyMultihash",
        // Authentication
        "[verification-timestamp-order]" => "TimestampPast",
        // Principal Lifecycle
        "[no-level-1-recovery]" => "KeyRevoked",
        "[dead-terminal]" => "KeyRevoked",
        // Rust cyphr library conflates UnknownSigner and UnknownTarget into UnknownKey
        "UnknownSigner" => "UnknownKey",
        // Pass through if not a constraint tag
        other => other,
    }
}

async fn run_golden_test(fixture_path: &PathBuf, pool: &Pool) {
    let content = fs::read_to_string(fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {:?}: {}", fixture_path, e));
    let fixture: Golden = serde_json::from_str(&content)
        .unwrap_or_else(|e| panic!("failed to parse {:?}: {}", fixture_path, e));

    // A naked revoke (SPEC 6.4) is judged by core's one validity rule and
    // must revoke a key the vector's genesis introduces.
    for envelope in fixture.naked_revokes.iter().flatten() {
        let envelope = serde_json::to_vec(envelope).expect("an envelope is JSON");
        let revoke = cyphr::revoke::parse_naked_revoke(&envelope)
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .unwrap_or_else(|e| panic!("{}: a naked revoke does not verify: {e}", fixture.name));
        let tmb = revoke.tmb().to_string();
        assert!(
            fixture.genesis_keys.iter().flatten().any(|k| k.tmb == tmb),
            "{}: the naked revoke names {tmb}, not a genesis key",
            fixture.name
        );
    }

    // Check if this is an error test
    let expected_error = fixture
        .expected
        .error
        .as_deref()
        .map(resolve_constraint_tag);

    // Resolve genesis keys from pool (fallibly for unsupported algorithms)
    let pool_keys: Vec<&PoolKey> = fixture
        .principal
        .iter()
        .map(|name| {
            pool.pool
                .key
                .iter()
                .find(|k| k.name == *name)
                .unwrap_or_else(|| panic!("{}: key '{}' not found in pool", fixture.name, name))
        })
        .collect();

    // Try to convert pool keys to domain keys (may fail for unsupported
    // algs). A key `setup.revoke_key` names reaches genesis already revoked.
    let revoked_at = |pk: &PoolKey| {
        fixture
            .setup
            .as_ref()
            .filter(|s| s.revoke_key.as_deref() == Some(pk.name.as_str()))
            .map(|s| cyphr::key::Revocation {
                rvk: s.revoke_at.unwrap_or(0),
                by: None,
            })
    };
    let genesis_keys: Result<Vec<Key>, cyphr::error::Error> = pool_keys
        .iter()
        .map(|pk| {
            let key = try_pool_key_to_domain(pk)?;
            Ok(match revoked_at(pk) {
                Some(r) => key.with_revocation(r),
                None => key,
            })
        })
        .collect();

    // Handle genesis-time errors (e.g., unsupported algorithm)
    let genesis_keys = match genesis_keys {
        Ok(keys) => keys,
        Err(e) => {
            // Genesis failed (e.g. unsupported algorithm)
            if let Some(expected) = expected_error
                && expected == e.name()
            {
                println!("  ✓ {} (expected error: {})", fixture.name, expected);
                return;
            }
            panic!(
                "{}: genesis failed with {:?}, but expected error was {:?}",
                fixture.name, e, expected_error
            );
        },
    };

    // A vector with no genesis key at all (`[no-empty-mr]`): there is no
    // principal to replay, so the proposition is the one the constraint
    // states, a state digest computed from zero children. Built from the
    // core's own key tree over no members.
    if genesis_keys.is_empty() {
        let sha256 = [coz::HashAlg::Sha256];
        let root = futures::executor::block_on(async {
            let mut store = cyphr::eml::MemoryStorage::new();
            let trees = cyphr::StateTrees::open(&mut store, &sha256).await?;
            trees
                .root(cyphr::Component::Key, coz::HashAlg::Sha256)
                .map(|_| ())
                .ok_or(cyphr::Error::EmptyMultihash)
        });
        match (root, expected_error) {
            (Err(e), Some(expected)) if e.name() == expected => {
                println!("  ✓ {} (expected error: {})", fixture.name, expected);
                return;
            },
            (got, _) => panic!(
                "{}: an empty key tree gave {got:?}, expected {expected_error:?}",
                fixture.name
            ),
        }
    }

    // A principal is its genesis key, the first listed; every further key
    // enters by a `key/create` the vector's commits carry (SPEC 5.1).
    let genesis_key = genesis_keys
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{}: no genesis key", fixture.name));
    let principal_res = Principal::implicit(genesis_key).await;

    let mut principal = match principal_res {
        Ok(p) => p,
        Err(e) => {
            let err_str = e.name();
            if let Some(expected) = expected_error
                && expected == err_str
            {
                println!("  ✓ {} (expected error: {})", fixture.name, expected);
                return;
            }
            panic!(
                "{}: genesis failed with {:?}, but expected error was {:?}",
                fixture.name, e, expected_error
            );
        },
    };

    // ========================================================================
    // Replay each line through the core's one replay entry point, the path
    // every consumer of a stored or fetched bundle takes: actions first,
    // then each transaction of `txs` as one transaction (SPEC 4.6.2).
    // ========================================================================
    // An embedded peer (SPEC 10.3) is replayed first, and every PR it held
    // is pinned on the test principal to the peer's tip.
    // A peer that embeds the test principal (a cycle) is pinned once the
    // principal's genesis commit is replayed, so it has a state to pin.
    let embedded = fixture.peer.as_ref().filter(|p| p.embedded);
    let after_genesis = embedded.is_some_and(embeds_root);
    if let Some(peer) = embedded.filter(|_| !after_genesis) {
        pin_embedded_peer(pool, peer, &fixture.name, &mut principal).await;
    }

    if let Some(commits) = &fixture.commits {
        // What the vector's bundles carry, to hold the replay to: no action
        // may be ignored or lost on the way into DT, whichever way it fails.
        let mut carried: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
        for (ci, commit) in commits.iter().enumerate() {
            // The lines are held history, judged as a replay is; an error
            // vector's last line is the submission it pins, judged as
            // admission is.
            if let Some(peer) = embedded.filter(|_| after_genesis && ci == 1) {
                pin_embedded_peer(pool, peer, &fixture.name, &mut principal).await;
            }
            let submitted = expected_error.is_some() && ci + 1 == commits.len();
            let replayed = match commit.bundle().decode() {
                Ok(bundle) if submitted => cyphr::replay::replay_bundle(&mut principal, &bundle)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.source),
                Ok(bundle) => {
                    carried.extend(
                        bundle
                            .as_actions()
                            .into_iter()
                            .flat_map(|only| only.actions())
                            .map(|c| c.czd().as_bytes().to_vec()),
                    );
                    cyphr::replay::replay_held(&mut principal, &bundle)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.source)
                },
                Err(e) => Err(match e.error {
                    cyphr::replay::WireError::Protocol(p)
                    | cyphr::replay::WireError::Header(p)
                    | cyphr::replay::WireError::Key(p) => p,
                    cyphr::replay::WireError::Shape(shape) => shape.into(),
                    // A bundle of no coz is no bundle at all, so decode
                    // names what replay named before the kinds were typed.
                    cyphr::replay::WireError::EmptyBundle => cyphr::Error::EmptyCommit,
                    other => panic!("{}: line {} is malformed: {other}", fixture.name, ci + 1),
                }),
            };
            if let Err(e) = replayed {
                match expected_error {
                    Some(expected) => {
                        assert_eq!(
                            e.name(),
                            expected,
                            "{}: wrong error at line {}: {e:?}",
                            fixture.name,
                            ci + 1
                        );
                        println!("  ✓ {} (expected error: {})", fixture.name, expected);
                        return;
                    },
                    None => panic!("{}: line {} failed: {e:?}", fixture.name, ci + 1),
                }
            }
        }

        // All commits processed — check for unexpected success on error test
        if let Some(expected) = expected_error {
            panic!(
                "{}: expected error '{}' but all commits succeeded",
                fixture.name, expected
            );
        }

        // A two-principal vector: replay the peer the same way, then the
        // merge status of the test principal (source) into it (SPEC 11.5.1).
        if let Some(peer) = fixture.peer.as_ref().filter(|p| !p.embedded) {
            let other = replay_peer(pool, peer, &fixture.name, principal.state()).await;
            let status = format!("{:?}", cyphr::merge_status(&principal, &other));
            assert_eq!(
                Some(status.as_str()),
                fixture.expected.merge_status.as_deref(),
                "{}: merge_status mismatch",
                fixture.name
            );
        }

        // Actions move no root of their own (SPEC 4.8.1), so a dropped one
        // is invisible to the expected roots below: count them.
        assert_eq!(
            principal.action_count(),
            carried.len(),
            "{}: DT holds a different number of actions than the vector carries",
            fixture.name
        );

        // Verify expected state
        verify_expected(&principal, &fixture.expected, &fixture.name);
        println!("  ✓ {}", fixture.name);
        return;
    }

    // No commits - check for genesis-only test
    panic!(
        "{}: fixture has no commits array - regenerate with fixture-gen",
        fixture.name
    );
}

/// The second principal of a two-principal vector, replayed through the
/// same entry point as the first.
/// Whether `peer`, or an embedded peer of it, embeds the test principal.
fn embeds_root(peer: &GoldenPeer) -> bool {
    peer.embeds_root || peer.peer.as_deref().is_some_and(embeds_root)
}

/// Replay `peer` after the embedded peers it holds, each pinned on it at its
/// tip, and `root` pinned on it if it embeds the test principal (SPEC
/// 10.3, transitive).
fn replay_peer<'a>(
    pool: &'a Pool,
    peer: &'a GoldenPeer,
    name: &'a str,
    root: &'a cyphr::PrincipalState,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Principal> + Send + 'a>> {
    Box::pin(async move {
        let first = pool
            .get(&peer.principal[0])
            .unwrap_or_else(|| panic!("{name}: peer key not in pool"));
        let mut other =
            Principal::implicit(try_pool_key_to_domain(first).expect("peer genesis key"))
                .await
                .expect("peer genesis");
        if let Some(below) = &peer.peer {
            let below = replay_peer(pool, below, name, root).await;
            pin_all(&mut other, &below);
        }
        if peer.embeds_root {
            pin_all(&mut other, root);
        }
        for (ci, commit) in peer.commits.iter().enumerate() {
            let bundle = commit.bundle().decode().expect("peer bundle");
            cyphr::replay::replay_bundle(&mut other, &bundle)
                .await
                .unwrap_or_else(|e| panic!("{name}: peer line {} failed: {e}", ci + 1));
        }
        other
    })
}

/// Pin every PR `below` held on `above` to `below`'s tip.
fn pin_all(above: &mut Principal, below: &cyphr::PrincipalState) {
    for commit in below.commits() {
        let pr = commit.pr().as_multihash().tagged_first().expect("PR");
        above
            .reveal_embedded(
                &pr.to_string(),
                cyphr::Tracking::Pin(Box::new(cyphr::Tip::new(below, 0))),
            )
            .expect("pin embedded");
    }
}

/// Replay the embedded `peer` and pin every PR it held on `principal`.
async fn pin_embedded_peer(pool: &Pool, peer: &GoldenPeer, name: &str, principal: &mut Principal) {
    let root = principal.state().clone();
    let other = replay_peer(pool, peer, name, &root).await;
    pin_all(principal, &other);
}

async fn run_golden_dir(subdir: &str) {
    let pool = test_fixtures::Pool::load_default();
    let dir = golden_dir().join(subdir);

    // A category with no directory has had its vectors renamed or never
    // generated; passing it would pin nothing.
    assert!(
        dir.is_dir(),
        "golden category {subdir} has no directory at {}",
        dir.display()
    );

    let mut count = 0;
    for entry in fs::read_dir(&dir).expect("failed to read dir") {
        let path = entry.expect("failed to read entry").path();
        if path.extension().is_some_and(|ext| ext == "json") {
            run_golden_test(&path, &pool).await;
            count += 1;
        }
    }
    assert!(count > 0, "golden category {subdir} holds no vector");
    println!("Ran {} test(s) from {}/", count, subdir);
}

// ============================================================================
// Tests - one per category
// ============================================================================

#[tokio::test]
async fn test_golden_mutations() {
    run_golden_dir("mutations").await;
}

#[tokio::test]
async fn test_golden_multi_key() {
    run_golden_dir("multi_key").await;
}

#[tokio::test]
async fn test_golden_algorithm_diversity() {
    run_golden_dir("algorithm_diversity").await;
}

#[tokio::test]
async fn test_golden_edge_cases() {
    run_golden_dir("edge_cases").await;
}

#[tokio::test]
async fn test_golden_actions() {
    run_golden_dir("actions").await;
}

#[tokio::test]
async fn test_golden_state_computation() {
    run_golden_dir("state_computation").await;
}

// @docket: rv-timestamp-monotone :: scripts/docket-run rv-timestamp-monotone
// @docket: rv-key-set :: scripts/docket-run rv-key-set
// @docket: rv-alg-support :: scripts/docket-run rv-alg-support
#[tokio::test]
async fn test_golden_errors() {
    run_golden_dir("errors").await;
}

#[tokio::test]
async fn test_golden_lifecycle() {
    run_golden_dir("lifecycle").await;
}

/// Data-action constraint vectors (SPEC 2.3.3): a `pre` in an action has no
/// meaning and does not refuse it.
#[tokio::test]
async fn test_golden_data_action_constraints() {
    run_golden_dir("data_action_constraints").await;
}

#[tokio::test]
async fn test_golden_witness() {
    run_golden_dir("witness").await;
}

/// Structural-constraint vectors (`[commit-one-or-more]`,
/// `[no-empty-mr]`): the vectors `constraint_coverage.md` names as TESTED.
/// Their expected errors are constraint tags, mapped to `Error` variants by
/// [`resolve_constraint_tag`].
#[tokio::test]
async fn test_golden_structural_constraints() {
    run_golden_dir("structural_constraints").await;
}

/// Key-authentication vectors (SPEC 6.4): a revoked key is never re-added.
#[tokio::test]
async fn test_golden_key_auth() {
    run_golden_dir("key_auth").await;
}

/// Last-key vectors (SPEC 6.2, 6.4, 11): every coz of a commit, its
/// `commit/create` included, is signed by a key active at that point; a
/// revoked key stays in KT and a delete removes it. Red if a replay accepts a
/// commit closed by a key the commit retired.
#[tokio::test]
async fn test_golden_last_key() {
    run_golden_dir("last_key").await;
}

/// Transaction grouping vectors (SPEC 3.7.5, 4, 4.1, 4.6.2): the SPEC 4
/// example as one two-coz transaction pins its TX (`txs_order`) and TR,
/// the same pair as two transactions pins another TR, and a transaction
/// mixing `typ`s is refused with `MixedTransactionTyp`. Red if a replay
/// applies each coz as its own transaction or accepts the mix.
#[tokio::test]
async fn test_golden_transaction_grouping() {
    run_golden_dir("transaction_grouping").await;
}

/// Merge vectors (SPEC 11.5.1): a merge alone is pending, an ack alone is
/// no merge, the two with equal fields are merged, and an ack naming
/// another `merge_from` leaves the merge pending.
#[tokio::test]
async fn test_golden_merge() {
    run_golden_dir("merge").await;
}

/// Embedding vectors (SPEC 10.3, 10.5): a principal embeds another's PR in
/// its KT and a key the embedded principal authorizes at its tip signs
/// for it, including a key added after the embedded PR. Red if the
/// embedded member's key is refused or the resulting roots drift.
#[tokio::test]
async fn test_golden_embedding() {
    run_golden_dir("embedding").await;
}

/// Numbered-key vectors (SPEC 4, n-arity): 256, 257 and 300 genesis keys,
/// and a delete back to 256, replayed through the core to the expected
/// roots. `replay_equivalence` already replays these vectors and pins each
/// expected `pr`; this test also recomputes the expected kr, sr, key_count
/// and level the runner compares, including the kr values `test-fixtures`'
/// numbered.rs only reasons over. Red if the fold past 256 keys, or a root
/// a numbered-key genesis yields, drifts from the corpus.
#[tokio::test]
async fn test_golden_numbered_keys() {
    run_golden_dir("numbered_keys").await;
}

// ============================================================================
// The naked-revoke vector (SPEC 6.4)
// ============================================================================

const NAKED_REVOKE_VECTOR: &str = "last_key_ends_with_naked_revoke";

fn naked_revoke_golden_path() -> PathBuf {
    golden_dir()
        .join("last_key")
        .join(format!("{NAKED_REVOKE_VECTOR}.json"))
}

fn read_naked_revoke_vector() -> serde_json::Value {
    let path = naked_revoke_golden_path();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "the naked-revoke vector is missing ({}): add the intent to \
             tests/intents/last_key.toml and regenerate with fixture-gen: {e}",
            path.display()
        )
    });
    serde_json::from_str(&text).expect("the vector is JSON")
}

/// The corpus pins a naked revoke: an intent states it, and the golden
/// carries it as `naked_revokes`, each entry a `{pay, sig, keys}` envelope
/// that core's one validity rule accepts and that revokes a genesis key.
#[test]
fn the_corpus_holds_a_naked_revoke_vector() {
    let intents = fs::read_to_string(tests_dir().join("intents").join("last_key.toml"))
        .expect("intents/last_key.toml");
    assert!(
        intents.contains(&format!("\"{NAKED_REVOKE_VECTOR}\"")),
        "intents/last_key.toml has no test named {NAKED_REVOKE_VECTOR}"
    );

    let vector = read_naked_revoke_vector();
    let revokes = vector["naked_revokes"]
        .as_array()
        .filter(|a| !a.is_empty())
        .expect("the golden carries a non-empty `naked_revokes` array");
    let genesis: Vec<&str> = vector["genesis_keys"]
        .as_array()
        .expect("genesis_keys")
        .iter()
        .filter_map(|k| k["tmb"].as_str())
        .collect();
    for envelope in revokes {
        let verified = cyphr::revoke::parse_naked_revoke(&serde_json::to_vec(envelope).unwrap())
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .unwrap_or_else(|e| panic!("the vector's revoke does not verify: {e}"));
        let tmb = verified.tmb().to_string();
        assert!(
            genesis.contains(&tmb.as_str()),
            "the revoke names {tmb}, not a genesis key"
        );
    }
}

/// Flip one byte of a revoke's signature: the one validity rule refuses it
/// as a bad signature, and the golden loader, which replays the vector,
/// refuses the vector. The untouched copy replays, so the flip is the only
/// difference between the two runs.
#[tokio::test]
async fn a_flipped_signature_byte_fails_the_naked_revoke_vector() {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    let vector = read_naked_revoke_vector();
    let mut tampered = vector.clone();
    let sig = tampered["naked_revokes"][0]["sig"]
        .as_str()
        .expect("the first revoke has a sig")
        .to_owned();
    let mut bytes = Base64UrlUnpadded::decode_vec(&sig).expect("sig is base64url");
    bytes[0] ^= 0x01;
    tampered["naked_revokes"][0]["sig"] = Base64UrlUnpadded::encode_string(&bytes).into();

    assert_eq!(
        cyphr::revoke::parse_naked_revoke(
            &serde_json::to_vec(&tampered["naked_revokes"][0]).unwrap()
        )
        .and_then(cyphr::revoke::ParsedRevoke::verify)
        .map(|_| ()),
        Err(cyphr::revoke::RevokeFailure::BadSignature),
        "core must refuse the flipped signature"
    );

    let dir = tempfile::tempdir().expect("scratch dir");
    let good = dir.path().join("good.json");
    let bad = dir.path().join("bad.json");
    fs::write(&good, serde_json::to_vec(&vector).unwrap()).unwrap();
    fs::write(&bad, serde_json::to_vec(&tampered).unwrap()).unwrap();

    // A spawned task, so a panic in the loader comes back as an error.
    async fn replay(path: PathBuf) -> Result<(), tokio::task::JoinError> {
        tokio::spawn(
            async move { run_golden_test(&path, &test_fixtures::Pool::load_default()).await },
        )
        .await
    }
    replay(good).await.expect("the untouched vector replays");
    assert!(
        replay(bad).await.is_err(),
        "the loader accepted a vector whose naked revoke has a flipped signature"
    );
}

/// The SPEC 20.2 message is carried verbatim: its czd is the SPEC's and its
/// pay text, in written member order, is the one the signature covers.
#[test]
fn the_corpus_holds_the_spec_message_verbatim() {
    let path = golden_dir().join("actions/spec_20_2_message_exact_bytes.json");
    let text = std::fs::read_to_string(&path).expect("the spec message vector");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    let action = v["commits"]
        .as_array()
        .expect("commits")
        .iter()
        .find_map(|c| c["actions"].get(0))
        .expect("a commit line holds the action");
    assert_eq!(
        v["digests"][0], "xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo",
        "the vector's czd is not the SPEC's"
    );
    let pay: &str = &serde_json::to_string(&action["pay"]).expect("pay");
    assert_eq!(
        pay,
        r#"{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}"#
    );
}

/// The corpus holds a commit whose pays are written out of key order (the
/// signature covers that order), so no implementation may sort them.
#[test]
fn the_corpus_holds_a_commit_of_key_unsorted_pays() {
    let path = golden_dir().join("edge_cases/commit_of_key_unsorted_pays.json");
    let text = std::fs::read_to_string(&path).expect("the unsorted vector");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    let unsorted = v["commits"][1]["txs"][0][0]["pay"]
        .as_object()
        .expect("pay")
        .keys()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|w| w[0] > w[1]);
    assert!(unsorted, "the vector holds no key-unsorted pay");
}

/// Every golden file under `dir`, at any depth.
fn all_golden_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            all_golden_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

/// Claim: an error vector has exactly one defect. Its failing commit (the
/// last line) is a commit as SPEC 4.1, 4.3 and 4.6.2 shape one, unless the
/// error it pins is itself the refusal of that shape: then the bundle is
/// refused at decode with that same error and no other. Without this a
/// vector whose commit was never closed would be refused for that, and its
/// own pinned error never reached.
///
/// Turns red if a vector's commit is malformed by accident, whatever error
/// the replay would have named before the shape was typed.
#[test]
fn an_error_vector_has_exactly_the_defect_it_pins() {
    // Raised by the shape of a commit, not by a state it is replayed in.
    let shape_named = |name: &str| {
        cyphr::replay::ShapeError::ALL
            .iter()
            .any(|s| s.name() == name)
    };
    let mut files = Vec::new();
    all_golden_files(&golden_dir(), &mut files);
    let mut judged = 0;
    for path in files {
        let fixture: Golden = serde_json::from_str(&fs::read_to_string(&path).expect("read"))
            .unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let Some(pinned) = fixture
            .expected
            .error
            .as_deref()
            .map(resolve_constraint_tag)
        else {
            continue;
        };
        let Some(last) = fixture.commits.iter().flatten().last() else {
            continue;
        };
        judged += 1;
        match last.bundle().decode() {
            // Data actions alone are no commit, so have no shape to hold.
            Ok(_) => {},
            Err(e) => {
                let named = match e.error {
                    cyphr::replay::WireError::Shape(s) => s.name(),
                    cyphr::replay::WireError::EmptyBundle => "EmptyCommit",
                    other => panic!("{}: refused at decode as {other}", fixture.name),
                };
                assert!(
                    shape_named(pinned) && named == pinned,
                    "{}: the failing commit is refused as {named} at decode, but the vector pins \
                     {pinned}",
                    fixture.name
                );
            },
        }
    }
    assert!(judged > 20, "only {judged} error vectors judged");
}
