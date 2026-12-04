//! Shared helper functions for CLI commands.
//!
//! These were previously duplicated across multiple command modules.
//! Consolidated per C.2 audit finding.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz::Thumbprint;
use cyphr::replay::WireBundle;
use cyphr::{Key, PrincipalGenesis};
use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::{CommitEntry, Genesis};

/// Type alias representing the concrete storage engine type used by the CLI.
pub type CliStorageEngine =
    StorageEngine<FjallBlobStore, FjallIndexer, cyphr_blob_fjall::storage_fjall::FjallStorage>;

/// A `Principal` the CLI mutates over an in-memory commit log, detached
/// from the engine's durable one: the engine's own append in
/// `submit_commit` is then the only write to that log. A command that
/// appended to it as well would leave it one leaf ahead of the chain, and
/// the next load would regenerate it from the blobs.
pub type CliPrincipal = cyphr::Principal<cyphr::eml::MemoryStorage>;

use crate::Error;
use crate::keystore::{Error as KeystoreError, JsonKeyStore, KeyBackend};

/// The one place a command opens the key backend. Selecting a backend at
/// runtime (an OS keychain, a hardware token) changes this function and
/// nothing else: commands see only the [`KeyBackend`] trait.
pub fn open_backend(cli: &crate::Cli) -> crate::Result<JsonKeyStore> {
    let keystore = JsonKeyStore::open(&cli.keystore)?;
    for t in keystore.tightened() {
        eprintln!(
            "tightened permissions on {}: {:04o} -> {:04o}",
            t.path.display(),
            t.from,
            t.to
        );
    }
    if let Some(d) = keystore.exposed_dir() {
        eprintln!(
            "warning: key directory {} is accessible to other users (mode {:04o}); not changed. \
             Keep the key file in a directory only you can reach",
            d.path.display(),
            d.mode
        );
    }
    Ok(keystore)
}

/// Drive `fut` to completion on the process's one runtime.
///
/// `main` builds the runtime once and runs the (synchronous) command body
/// on a blocking-pool thread, so this blocks that thread on the runtime's
/// handle. Every await in a command, and every connection pool a
/// connector holds, therefore lives on the same runtime for the whole
/// process; a per-call runtime would strand a pool's background tasks when
/// the call returned.
pub fn block_on<F: std::future::Future>(fut: F) -> crate::Result<F::Output> {
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|e| std::io::Error::other(format!("no process runtime: {e}")))?;
    Ok(handle.block_on(fut))
}

/// Get Unix timestamp as i64 seconds: the core's one clock.
pub fn current_timestamp() -> i64 {
    cyphr::principal::system_clock()
}

/// A key's thumbprint as the CLI prints one, `ALG:digest` (SPEC "Digest
/// Labeling": alone, outside a coz, a digest identifier carries its
/// algorithm): labelled by the key's own hash algorithm, never guessed
/// from the digest's width.
pub fn labelled_key(key: &Key) -> crate::Result<String> {
    Ok(key.tmb_tagged()?.to_string())
}

/// [`labelled_key`] of the keystore's key `tmb` (the bare base64url digest
/// the keystore holds it under).
pub fn labelled_tmb(keystore: &impl KeyBackend, tmb: &str) -> crate::Result<String> {
    labelled_key(&load_key_from_keystore(keystore, tmb)?)
}

/// [`labelled_key`] of the key `tmb` the principal has held, active or not.
pub fn labelled_held(principal: &CliPrincipal, tmb: &str) -> crate::Result<String> {
    let held = Thumbprint::from_bytes(decode_b64(tmb)?);
    principal
        .held_tmb_tagged(&held)
        .map(|digest| digest.to_string())
        .ok_or_else(|| Error::InvalidArgument(format!("{tmb} is a key the principal never held")))
}

/// Load a cyphr Key from keystore by thumbprint.
pub fn load_key_from_keystore(keystore: &impl KeyBackend, tmb: &str) -> crate::Result<Key> {
    let stored = keystore.public(tmb)?;
    let now = current_timestamp();

    // The keystore is local trust, but a corrupted or swapped record must
    // not yield a key whose tmb is not its pub's thumbprint.
    Ok(Key::new(
        stored.alg,
        Thumbprint::from_bytes(decode_b64(tmb)?),
        stored.pub_key,
    )?
    .with_first_seen(now)
    .with_tag(stored.tag))
}

/// Extract genesis from stored commits.
///
/// Strategy depends on whether a keystore is available:
///
/// **With keystore**: Look up the signer of the first coz by
/// thumbprint (`pay.tmb`). This is the correct approach for import,
/// where the genesis key (signer) may not be in the commit's `keys` but
/// the *new* key being added might be.
///
/// **Without keystore**: the first commit's `keys` entries its
/// `key/create` cozies name, in transaction order. This works for
/// inspect/verify/list where all key material is in the commits
/// themselves.
pub fn extract_genesis_from_commits(
    commits: &[CommitEntry],
    keystore: Option<&impl KeyBackend>,
) -> crate::Result<Genesis> {
    let first_commit = commits.first().ok_or(Error::MissingField("commits"))?;
    let named = |tmb: &str| first_commit.keys.iter().find(|k| k.tmb == tmb);
    let decoded = first_commit
        .bundle()
        .map_err(|e| Error::InvalidArgument(format!("the first commit does not serialize: {e}")))?
        .decode()
        .map_err(|e| Error::InvalidArgument(format!("the first commit does not decode: {e}")))?;

    // When keystore is available, prefer signer-based lookup.
    // The signer of the first coz IS the genesis key.
    if let Some(ks) = keystore
        && let Some(first) = decoded.cozies().next()
    {
        let signer_tmb = first.header().tmb.to_b64();
        // The keystore is the local authority: a key in the
        // (untrusted) bundle never overrides it.
        if let Ok(key) = load_key_from_keystore(ks, &signer_tmb) {
            return Ok(Genesis::Implicit(key));
        }

        // Not in the keystore: fall back to the self-signed genesis
        // key the bundle discloses.
        if let Some(entry) = named(&signer_tmb) {
            return entry_key(entry).map(Genesis::Implicit);
        }
    }

    // No keystore or signer lookup failed: the keys the genesis commit
    // discloses.
    let mut genesis_keys: Vec<Key> = match decoded.genesis_keys() {
        Some(Ok(keys)) => keys.into_iter().cloned().collect(),
        Some(Err(e)) => return Err(Error::InvalidArgument(format!("the first commit: {e}"))),
        None => Vec::new(),
    };

    if genesis_keys.is_empty() {
        return Err(Error::MissingField("genesis key in the first commit"));
    }

    if genesis_keys.len() == 1 {
        Ok(Genesis::Implicit(genesis_keys.remove(0)))
    } else {
        Ok(Genesis::Disclosed(genesis_keys))
    }
}

/// A commit `keys` entry as a [`Key`].
fn entry_key(entry: &cyphr_storage::KeyEntry) -> crate::Result<Key> {
    entry.to_key().map_err(|e| match e {
        cyphr::replay::WireError::Key(refusal) => refusal.into(),
        other => Error::InvalidArgument(format!("key {}: {other}", entry.tmb)),
    })
}

/// Open the store the CLI options name, refusing a path that holds none:
/// for a command that reads or changes an identity that already exists, so
/// a mistyped `--store` is an error, not a new empty store.
pub fn parse_store(cli: &crate::Cli) -> crate::Result<CliStorageEngine> {
    let path = store_path(cli)?;
    refuse_interrupted_swap(path)?;
    open_existing_store(path, cli.total_check)
}

/// Whether the store the CLI options name exists.
pub fn store_exists(cli: &crate::Cli) -> crate::Result<bool> {
    Ok(holds_store(store_path(cli)?))
}

/// Open the store for a command that creates it only when `upgrade` makes
/// an identity's first commit there; otherwise a missing store is refused.
/// Creating one is said on stderr, naming the path.
pub fn parse_store_for_commit(cli: &crate::Cli, upgrade: bool) -> crate::Result<CliStorageEngine> {
    if !upgrade {
        return parse_store(cli);
    }
    let created = !store_exists(cli)?;
    let store = parse_or_create_store(cli)?;
    if created {
        eprintln!("created a new store at {}", store_path(cli)?.display());
    }
    Ok(store)
}

/// Open the store the CLI options name, creating it if absent: for a
/// command whose job is to start a store (`init`, `upgrade`, a `--upgrade`
/// that makes an identity's first commit, `import`, `fetch`, `gossip
/// import`, `pair accept`, the verifier's own store).
pub fn parse_or_create_store(cli: &crate::Cli) -> crate::Result<CliStorageEngine> {
    let path = store_path(cli)?;
    refuse_interrupted_swap(path)?;
    open_store(path, cli.total_check)
}

/// Refuse to open a store that is missing while a store swap left siblings
/// behind: opening would silently create an empty store beside the real
/// history. A store that was never created (no siblings) opens normally.
pub fn refuse_interrupted_swap(path: &std::path::Path) -> crate::Result<()> {
    if path.exists() {
        return Ok(());
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Ok(());
    };
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(parent)?
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                n.strip_prefix(name).is_some_and(|rest| {
                    rest == super::network::SWAP_MARKER
                        || rest == super::network::SCRATCH_SUFFIX
                        || rest.starts_with(super::network::BACKUP_PREFIX)
                })
            })
        })
        .map(|e| e.path())
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    found.sort();
    Err(Error::InterruptedSwap {
        store: path.to_owned(),
        found,
    })
}

/// The directory a `file:<path>` store URI names.
pub fn store_path(cli: &crate::Cli) -> crate::Result<&std::path::Path> {
    cli.store
        .strip_prefix("file:")
        .map(std::path::Path::new)
        .ok_or_else(|| {
            Error::InvalidArgument(format!(
                "unsupported store URI: {} (expected file:<path>)",
                cli.store
            ))
        })
}

/// Whether `path` holds a store: the directories `open_store` makes.
fn holds_store(path: &std::path::Path) -> bool {
    path.join("blobs").is_dir() || path.join("index").is_dir()
}

/// Open the store rooted at `path`, refusing a path that holds none.
pub fn open_existing_store(
    path: &std::path::Path,
    total_check: bool,
) -> crate::Result<CliStorageEngine> {
    if !holds_store(path) {
        return Err(Error::InvalidArgument(format!(
            "{} holds no store; check --store",
            path.display()
        )));
    }
    open_store(path, total_check)
}

/// Open (creating if absent) the store rooted at `path`.
///
/// `total_check` discards the index and rebuilds it instead of healing
/// manifest-backed gaps lazily on first use.
pub fn open_store(path: &std::path::Path, total_check: bool) -> crate::Result<CliStorageEngine> {
    let db = fjall::Database::builder(path.join("blobs")).open()?;
    let blob_store = FjallBlobStore::from_database(db.clone())?;
    let indexer = FjallIndexer::open(&path.join("index"))?;
    let logs = cyphr_blob_fjall::EmlLogs::new(db)?;
    let engine = StorageEngine::with_log_factory(blob_store, indexer, logs);

    if total_check {
        block_on(engine.rebuild_index_from_scratch())??;
    }

    Ok(engine)
}

/// Get the principal ID from a Principal.
///
/// This must be *stable*: it is used as the storage engine's lookup key for
/// this principal's tip across its entire lifetime, so calling it again
/// after further commits have been applied must still yield the same
/// string it returned right after genesis.
///
/// Established (Level 3+) principals key off `pg()`, which is frozen for
/// life the moment `principal/create` sets it. A principal that has not
/// committed yet (the CLI commits its genesis before its first key change)
/// has no stable field to key off other than `genesis_key()`, which is
/// fixed at construction and never mutated afterward. `pr()` is NOT stable here: it
/// is the live, continuously-recomputed Principal State, which moves with
/// every subsequent commit -- using it produced a different "stable" ID on
/// every save once any operation happened after genesis, silently losing
/// the principal's own tip.
///
/// So a nascent principal's ID is the genesis-time PR, recomputed by
/// rebuilding a throwaway `Principal` from the genesis key (looked up in
/// `keystore` by its still-immutable thumbprint) -- byte-identical to what
/// `init` computed and showed the user, regardless of how many mutations
/// this principal has since accumulated.
pub fn get_principal_id_from_principal<S: cyphr::eml::Storage>(
    principal: &cyphr::Principal<S>,
    keystore: &impl KeyBackend,
) -> crate::Result<PrincipalGenesis> {
    if let Some(pg) = principal.pg() {
        return Ok(pg.clone());
    }

    let genesis_key = load_key_from_keystore(keystore, principal.genesis_key())?;
    Ok(cyphr::PrincipalState::genesis(genesis_key)?.pr_id()?)
}

/// The name a keystore holds a Level 1 identity's genesis key under: the
/// thumbprint, which is the digest of the id itself (SPEC 3.1).
pub fn keystore_name(identity: &PrincipalGenesis) -> crate::Result<String> {
    use cyphr::StateDigest;
    Ok(Base64UrlUnpadded::encode_string(
        identity.as_multihash().first_variant()?,
    ))
}

/// Load a principal from the storage engine, detached from its durable
/// commit log ([`CliPrincipal`]); [`save_principal_to_engine`] writes what
/// the caller then commits.
pub fn load_principal_from_engine(
    engine: &CliStorageEngine,
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
) -> crate::Result<CliPrincipal> {
    block_on(async {
        if let Some(at_tip) = engine.at_tip(identity).await? {
            return Ok(at_tip.detach().await?);
        }
        keystore_principal(keystore, identity).await
    })?
}

/// The principal of `identity` when it matches a keystore thumbprint
/// directly: that IS implicit (single-key) genesis, independent of whether
/// a tip has been stored yet. A multi-key principal exists only through its
/// genesis commit (SPEC 5.1), so with no tip there is nothing to resolve it
/// from. Reads only the keystore; no store is opened.
pub fn load_principal_from_keystore(
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
) -> crate::Result<CliPrincipal> {
    block_on(keystore_principal(keystore, identity))?
}

async fn keystore_principal(
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
) -> crate::Result<CliPrincipal> {
    let tmb = keystore_name(identity)?;
    if keystore.public(&tmb).is_err() {
        return Err(crate::Error::UnresolvableGenesis(identity.to_string()));
    }
    let genesis_key = load_key_from_keystore(keystore, &tmb)?;
    Ok(cyphr::Principal::implicit(genesis_key).await?)
}

/// Resolve `principal`'s genesis from its own `genesis_key()` and the local
/// `keystore`. Every further key enters by a `key/create` its commits
/// carry, so the genesis key alone replays it.
///
/// # Errors
///
/// Returns an error if the genesis key's thumbprint is not found in
/// `keystore` (e.g. an imported principal whose genesis material never
/// lived in this local keystore) — callers fall back to reconstructing
/// genesis from stored blob material instead (see
/// [`extract_genesis_from_commits`]).
fn resolve_local_genesis<S: cyphr::eml::Storage>(
    principal: &cyphr::Principal<S>,
    keystore: &impl KeyBackend,
) -> crate::Result<Genesis> {
    Ok(Genesis::Implicit(load_key_from_keystore(
        keystore,
        principal.genesis_key(),
    )?))
}

/// Save a principal's new commits to the storage engine.
///
/// Generic over `principal`'s own Commit Tree backend `S`: only `engine`'s
/// own durable storage is written to — `principal`'s backend is read-only
/// here, via `cyphr_storage::export_commits`.
pub fn save_principal_to_engine<S: cyphr::eml::Storage>(
    engine: &CliStorageEngine,
    keystore: &impl KeyBackend,
    principal: &cyphr::Principal<S>,
) -> crate::Result<()> {
    block_on(async {
        let principal_id = get_principal_id_from_principal(principal, keystore)?;

        let tip = engine.get_tip(&principal_id).await?;

        let stored_count = tip.map(|t| t.commit_count as usize).unwrap_or(0);

        // A line is new when the commits before it are not all stored yet.
        // An action-only line forms no commit, so it does not count toward
        // `stored_count`; one stored already hashes to the same manifest, so
        // submitting it again changes nothing.
        let mut commits_before = 0usize;
        for commit in &cyphr_storage::export_commits(principal)? {
            let is_new = commits_before >= stored_count;
            if !commit.commit_id.is_empty() {
                commits_before += 1;
            }
            if !is_new {
                continue;
            }
            let bundle = commit.bundle().map_err(crate::Error::Json)?;

            // Resolve the genesis from what this caller knows locally (its
            // genesis key); the engine reads a stored principal's genesis
            // from its first commit anyway.
            let genesis = match resolve_local_genesis(principal, keystore) {
                Ok(genesis) => genesis,
                Err(_) => {
                    extract_genesis_from_commits(std::slice::from_ref(commit), Some(keystore))?
                },
            };

            match engine
                .submit_commit(&principal_id, Some(genesis), &bundle)
                .await
            {
                Ok(_) => {},
                Err(e) => return Err(e.into()),
            }
        }

        Ok(())
    })?
}

/// Retrieve all commits for an identity from the storage engine.
pub fn get_commits_from_engine(
    engine: &CliStorageEngine,
    identity: &PrincipalGenesis,
) -> crate::Result<Vec<CommitEntry>> {
    block_on(async {
        let patch = engine.get_patch(identity, None, None).await?;
        patch
            .entries
            .iter()
            .map(|entry| {
                Ok(CommitEntry {
                    commit_id: entry.commit.commit_id.clone(),
                    auth_root: entry.commit.ar.clone(),
                    sr: entry.commit.sr.clone(),
                    pr: entry.commit.pr.clone(),
                    ..CommitEntry::from_bundle(&entry.bundle).map_err(crate::Error::Json)?
                })
            })
            .collect()
    })?
}

/// One stored commit as the exact wire bundle the store holds, so a peer
/// receives the bytes the commit's digests were computed over.
pub struct RawCommit {
    /// The commit id (tagged digest).
    pub commit_id: String,
    /// The commit's bundle, grouped by transaction.
    pub bundle: WireBundle,
}

/// A principal's stored history as raw wire bundles, oldest first. Empty
/// when the store holds nothing for `principal_id`.
pub async fn raw_chain(
    engine: &CliStorageEngine,
    principal_id: &PrincipalGenesis,
) -> crate::Result<Vec<RawCommit>> {
    if engine.get_tip(principal_id).await?.is_none() {
        return Ok(Vec::new());
    }
    Ok(engine
        .get_patch(principal_id, None, None)
        .await?
        .entries
        .into_iter()
        .map(|entry| RawCommit {
            commit_id: entry.commit.commit_id,
            bundle: entry.bundle,
        })
        .collect())
}

/// The genesis a locally held keystore can state for `identity`, if any:
/// the key itself, when `identity` is a key's thumbprint. `None` means the
/// genesis must come from stored blobs or the peer's.
pub fn local_genesis(
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
) -> crate::Result<Option<Genesis>> {
    let tmb = keystore_name(identity)?;
    if keystore.public(&tmb).is_ok() {
        return Ok(Some(Genesis::Implicit(load_key_from_keystore(
            keystore, &tmb,
        )?)));
    }
    Ok(None)
}

/// Decode base64url string to bytes.
pub fn decode_b64(s: &str) -> crate::Result<Vec<u8>> {
    Ok(Base64UrlUnpadded::decode_vec(s)?)
}

/// Generate a new keypair inside `keystore`.
///
/// Returns the thumbprint string and a `cyphr::Key` for protocol
/// operations; the private half never leaves the backend.
pub fn generate_key(
    keystore: &mut impl KeyBackend,
    algo: &str,
    tag: Option<&str>,
) -> crate::Result<(String, Key)> {
    let info = keystore.generate(algo, tag).map_err(|e| match e {
        KeystoreError::UnknownAlgorithm(a) => {
            Error::InvalidArgument(format!("unknown algorithm: {a}"))
        },
        other => other.into(),
    })?;

    let key = Key::from_pub_key(info.alg, info.pub_key)?
        .with_first_seen(current_timestamp())
        .with_tag(info.tag);

    Ok((info.tmb, key))
}

/// A czd named outside a coz, labelled with the hash it is in (`ALG:digest`).
pub fn labelled_czd(alg: cyphr::HashAlg, czd: &coz::Czd) -> crate::Result<String> {
    Ok(cyphr::state::TaggedDigest::new(alg, czd.as_bytes().to_vec())?.to_string())
}

/// Sign the pay `pay_bytes` as it stands through `signer`, as
/// `coz::sign_json` does with raw key bytes: the signature over the pay's
/// canonical hash, and the czd of the signed coz.
pub fn sign_pay(
    signer: &impl cyphr::signer::Signer,
    pay_bytes: &[u8],
) -> crate::Result<(Vec<u8>, coz::Czd)> {
    let alg = signer.alg();
    let cad = cyphr::parsed_coz::compute_cad(pay_bytes, alg)
        .ok_or_else(|| Error::Signing(format!("cannot canonicalize pay for {alg}")))?;
    let sig = block_on(signer.sign(&cad))?.map_err(|e| Error::Signing(e.to_string()))?;
    let czd = cyphr::parsed_coz::compute_czd(pay_bytes, &sig, alg)
        .ok_or_else(|| Error::Signing("the czd cannot be computed".into()))?;
    Ok((sig, czd))
}

/// Whether the action `blob` is signed by a key `principal_id` ever held:
/// a refusal for an inactive signer is then a verdict its history flipped,
/// ignored (SPEC 6.2); a stranger key's is not.
async fn signed_by_held_key(
    engine: &CliStorageEngine,
    principal_id: &PrincipalGenesis,
    blob: &[u8],
) -> crate::Result<bool> {
    let coz = cyphr::replay::StoredCoz::from_wire(blob)
        .map_err(|e| cyphr_storage::engine::EngineError::MalformedBlob(e.to_string()))?;
    let Some(principal) = engine.at_tip(principal_id).await? else {
        return Ok(false);
    };
    Ok(principal.held_key(&coz.header().tmb))
}

/// Submit a peer's or a store's history to `engine`: the commits from the
/// one at `from` on, then every action (actions hold no chain position,
/// SPEC 4.8.1), one at a time. One the engine already holds is a no-op
/// (SPEC 7.6), and one whose signer was not active at its own `now` on
/// this history is ignored (SPEC 6.2). Returns the commits applied.
pub async fn submit_history(
    engine: &CliStorageEngine,
    principal_id: &PrincipalGenesis,
    genesis: Option<Genesis>,
    commits: &[WireBundle],
    actions: &[Vec<Vec<u8>>],
    from: usize,
) -> crate::Result<usize> {
    let mut applied = 0;
    for bundle in commits.iter().skip(from) {
        engine
            .submit_commit(principal_id, genesis.clone(), bundle)
            .await?;
        applied += 1;
    }
    for blob in actions.iter().flatten() {
        let one = WireBundle::actions(vec![blob.clone()]);
        match engine
            .submit_commit(principal_id, genesis.clone(), &one)
            .await
        {
            Ok(_) => {},
            Err(cyphr_storage::engine::EngineError::Protocol(e))
                if e.is_inactive_signer()
                    && signed_by_held_key(engine, principal_id, blob).await? => {},
            Err(e) => return Err(e.into()),
        }
    }
    Ok(applied)
}

/// A coz signer's thumbprint labelled by the hash algorithm of the coz's
/// own `alg`.
pub fn labelled_signer(coz: &cyphr::parsed_coz::VerifiedCoz) -> crate::Result<String> {
    Ok(
        cyphr::state::TaggedDigest::new(coz.hash_alg(), coz.signer().as_bytes().to_vec())?
            .to_string(),
    )
}
