//! The server's own Cyphr principal.
//!
//! When the server is keyed, its signing key is more than a bare keypair:
//! it is the sole genesis key of an explicit Level-3 principal whose
//! Principal Genesis (PG) is a stable, rotation-surviving identifier. This
//! module creates that principal on first keyed boot, loads it on later
//! boots, and exercises key rotation on its own chain — all through the
//! ordinary validated storage path, so the server is an ordinary principal
//! in its own store (SPEC.md §3.7.1, §5.1).
//!
//! Keyless operation is unaffected: with no signing key there is no
//! principal and nothing here runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr_storage::engine::EngineError;
use cyphr_storage::{Genesis, KeyEntry};
use serde_json::json;

use super::ServerIdentity;

/// `first_seen` stamped on the server's genesis key. Fixed (not wall-clock)
/// so the genesis key — and therefore the PG derived from it — is
/// reproducible: the same signing key always yields the same principal.
pub const GENESIS_FIRST_SEEN: i64 = 0;

/// The `typ` authority segment of the server's own chain cozies (SPEC
/// §7.2). Unlike a login audience, this segment is never matched against an
/// external value — it is only formatted into the `typ` and signed over
/// consistently (see `cyphr::commit`'s `finalize_with_software`), so a fixed
/// value is sufficient. It matches the authority the rest of the corpus
/// uses for constructed chains.
const CHAIN_AUTHORITY: &str = "cyphr.me";

/// The concrete storage engine the server runs on.
type ServerEngine = cyphr_storage::engine::StorageEngine<
    cyphr_blob_fjall::FjallBlobStore,
    cyphr_index_fjall::FjallIndexer,
    cyphr_blob_fjall::storage_fjall::FjallStorage,
>;

/// Errors bootstrapping or rotating the server's own principal.
#[derive(Debug, thiserror::Error)]
pub enum ServerPrincipalError {
    /// The storage engine rejected a read or write.
    #[error("server principal storage: {0}")]
    Engine(#[from] cyphr_storage::engine::EngineError),

    /// Chain construction or replay failed in the core protocol.
    #[error("server principal chain: {0}")]
    Chain(#[from] cyphr::Error),

    /// Writing the signing-key file failed.
    #[error("server principal io: {0}")]
    Io(#[from] std::io::Error),

    /// Loading or writing the signing-key file failed.
    #[error("server principal signing key: {0}")]
    KeyFile(#[from] super::AuthError),

    /// A wire document could not be encoded.
    #[error("server principal document ({})", super::json_fault(.0))]
    Malformed(#[from] serde_json::Error),

    /// coz rejected the server key while signing a chain coz, or a stored
    /// key record could not be decoded.
    #[error("server key cannot sign chain cozies for algorithm {0}")]
    Signing(String),

    /// The principal the index names for the signing key has no chain in
    /// storage, or its chain does not state a genesis key: the index and
    /// the record disagree.
    #[error("server principal {0} has no readable chain in storage")]
    ChainMissing(PrincipalGenesis),

    /// The configured signing key is not an active key of the server's own
    /// chain at its tip: the key file and the chain have drifted apart, or
    /// the key was rotated out.
    #[error("the configured signing key is not an active key of the server principal's chain")]
    KeyNotActive,

    /// More than one principal has the signing key active, so the server
    /// cannot tell which is its own and refuses to start.
    #[error("the signing key is active in more than one principal: {}", .0.join(", "))]
    AmbiguousKey(Vec<String>),

    /// An offline command needs an established server principal, and this
    /// data directory has none: `cyphr-server init` was never run here.
    #[error(
        "no server principal in {0}: run `cyphr-server init` with this signing key to create it, \
         then retry"
    )]
    NotEstablished(String),

    /// No principal in the store holds the signing key, so the server has
    /// no identity here and does not make one. Typical cause: the store was
    /// restored from a backup taken before the key rotated, or the key file
    /// is not this server's.
    #[error(
        "no principal in the store holds the signing key {0}: refusing to start; fetch the \
         server's newer commits from a peer, restore the key file that matches this store, or \
         create a new server identity deliberately with `cyphr-server init`"
    )]
    NoServerPrincipal(String),

    /// `cyphr-server init` found the key already held by a principal.
    #[error("a principal already holds the signing key: {0}; nothing to create")]
    AlreadyEstablished(PrincipalGenesis),
}

/// The point at which [`ServerPrincipal::rotate_through`] stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStep {
    /// The new key is written and fsynced to `<path>.next`; the chain is
    /// unchanged.
    Staged,
    /// `key/replace` is committed; the key file still holds the retired key.
    Committed,
    /// `.next` is renamed over the key file: the rotation is complete.
    Promoted,
}

/// What [`ServerPrincipal::reconcile_key_file`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyReconciliation {
    /// No `.next` beside the key file.
    Clean,
    /// A `.next` holding a key the chain has active replaced the key file:
    /// a rotation committed but did not finish.
    Adopted,
    /// A `.next` the chain does not know (an unfinished or failed rotation,
    /// or a torn one) was removed.
    Discarded,
}

/// The server acting as its own Cyphr principal.
///
/// Holds the stable PG (the engine `principal_id` under which the chain is
/// served) and the material needed to reload and extend that chain. The
/// current signing key is not held in memory: the signing-key file at
/// `signing_key_path` is the single source of truth, so a rotation that
/// rewrites that file (and the fresh boot that reads it) can never act on a
/// stale key.
pub struct ServerPrincipal {
    pg: PrincipalGenesis,
    genesis_key: cyphr::Key,
    signing_key_path: PathBuf,
}

impl ServerPrincipal {
    /// Create the server's principal: the one-time `cyphr-server init`.
    /// Nothing else creates it; `serve` only [`load`](Self::load)s it, so a
    /// store that does not hold the server's key (restored from before a
    /// rotation, or the wrong key file) never silently gets a second
    /// identity.
    ///
    /// `identity` is the key currently on disk at `signing_key_path`; the
    /// path is retained so [`rotate`](Self::rotate) can rewrite the file.
    /// The genesis key (and therefore the PG) is deterministic from the
    /// identity. The store may already hold other principals (a witness
    /// that becomes keyed).
    ///
    /// # Errors
    ///
    /// [`ServerPrincipalError::AlreadyEstablished`] when a principal already
    /// holds the key, and everything [`find`](Self::find) refuses.
    pub async fn create(
        engine: &ServerEngine,
        identity: Arc<ServerIdentity>,
        signing_key_path: &Path,
    ) -> Result<Self, ServerPrincipalError> {
        if let Some(found) = Self::find(engine, &identity, signing_key_path).await? {
            return Err(ServerPrincipalError::AlreadyEstablished(found.pg));
        }
        let genesis_key = genesis_key_from_identity(&identity)?;
        let (pg, bundle) = build_genesis(&identity, &genesis_key).await?;
        let commit = bundle.decode_commit().map_err(EngineError::from)?;
        engine
            .submit_commit(
                &pg,
                Some(Genesis::Disclosed(vec![genesis_key.clone()])),
                &commit,
            )
            .await?;
        Ok(Self {
            pg,
            genesis_key,
            signing_key_path: signing_key_path.to_path_buf(),
        })
    }

    /// The server's principal, found by asking the key index which
    /// principal holds `identity`'s key. Nothing is created.
    ///
    /// # Errors
    ///
    /// [`ServerPrincipalError::NoServerPrincipal`] when no principal holds
    /// the key, and everything [`find`](Self::find) refuses.
    pub async fn load(
        engine: &ServerEngine,
        identity: &ServerIdentity,
        signing_key_path: &Path,
    ) -> Result<Self, ServerPrincipalError> {
        match Self::find(engine, identity, signing_key_path).await? {
            Some(found) => Ok(found),
            None => Err(ServerPrincipalError::NoServerPrincipal(
                identity_thumbprint(identity)?.to_b64(),
            )),
        }
    }

    /// The principal that has `identity`'s key active, found by asking the
    /// key index which principal holds it, or `None` when no principal ever
    /// introduced the key. Nothing is created.
    ///
    /// The genesis key comes from the principal's own chain: after a rotation
    /// it differs from the key file's, and only the genesis key can
    /// reconstruct the chain.
    ///
    /// # Errors
    ///
    /// [`ServerPrincipalError::KeyNotActive`] when principals introduced the
    /// key and none has it active (it was rotated out);
    /// [`ServerPrincipalError::AmbiguousKey`] when more than one has it
    /// active.
    pub async fn find(
        engine: &ServerEngine,
        identity: &ServerIdentity,
        signing_key_path: &Path,
    ) -> Result<Option<Self>, ServerPrincipalError> {
        let tmb = identity_thumbprint(identity)?;
        let (introduced, active) = active_holders(engine, &tmb).await?;
        let pg = match active.as_slice() {
            [] if introduced == 0 => return Ok(None),
            [] => return Err(ServerPrincipalError::KeyNotActive),
            [one] => one.clone(),
            many => {
                return Err(ServerPrincipalError::AmbiguousKey(
                    many.iter().map(ToString::to_string).collect(),
                ));
            },
        };
        // The chain is read from its own stored genesis.
        let genesis_key = match engine.resolve_genesis(&pg, &[]).await? {
            Genesis::Implicit(key) => Some(key),
            Genesis::Disclosed(keys) => keys.into_iter().next(),
            _ => None,
        }
        .ok_or_else(|| ServerPrincipalError::ChainMissing(pg.clone()))?;
        Ok(Some(Self {
            pg,
            genesis_key,
            signing_key_path: signing_key_path.to_path_buf(),
        }))
    }

    /// Finish or abandon an interrupted rotation, deciding by the stored
    /// chain: a `<signing_key_path>.next` whose key the chain has active is
    /// renamed over the key file; one whose key it does not know is
    /// removed. Run before the key file is loaded, so a boot always signs
    /// with the key its chain has active.
    ///
    /// A `.next` no principal has active (including one with no server
    /// chain at all) cannot be vouched for and is removed.
    pub async fn reconcile_key_file(
        engine: &ServerEngine,
        signing_key_path: &Path,
    ) -> Result<KeyReconciliation, ServerPrincipalError> {
        if !super::next_key_path(signing_key_path).exists() {
            return Ok(KeyReconciliation::Clean);
        }
        // Only a `.next` whose bytes do not parse is a torn staging write,
        // which cannot be active on any chain. A file that could not be
        // read at all (permissions, I/O) may hold a key the chain already
        // has: it is kept and the boot refuses.
        let vouched = match ServerIdentity::load_from_path(super::next_key_path(signing_key_path)) {
            Ok(staged) => {
                let (_, active) = active_holders(engine, &identity_thumbprint(&staged)?).await?;
                !active.is_empty()
            },
            Err(e) if e.is_torn_write() => false,
            Err(e) => return Err(e.into()),
        };
        if vouched {
            super::promote_staged_key(signing_key_path)?;
            Ok(KeyReconciliation::Adopted)
        } else {
            super::discard_staged_key(signing_key_path)?;
            Ok(KeyReconciliation::Discarded)
        }
    }

    /// The server principal's stable tagged PG — the identifier its chain
    /// is served under (`engine.get_tip(pg)`).
    pub fn pg(&self) -> &PrincipalGenesis {
        &self.pg
    }

    /// The sole genesis key (public material), needed to reload or
    /// independently verify the chain via `Genesis::Disclosed`.
    pub fn genesis_key(&self) -> &cyphr::Key {
        &self.genesis_key
    }

    /// Rotate the server's signing key on its own chain: activate
    /// `new_keypair`, retire the current key, leave the PG unchanged.
    ///
    /// Both halves of the swap are persisted, in an order that makes every
    /// crash point recoverable at the next boot (see
    /// [`reconcile_key_file`](Self::reconcile_key_file)):
    ///
    /// 1. `new_keypair` is written to `<signing_key_path>.next` and fsynced, before the chain knows
    ///    about it, so the private half of any key the chain activates already exists on disk.
    /// 2. The chain is extended with a `key/replace` (the public truth).
    /// 3. `.next` is renamed over the key file and the directory fsynced.
    ///
    /// A crash after 1 leaves a `.next` the chain does not know (discarded
    /// at boot); after 2, a `.next` the chain has active (adopted at boot);
    /// after 3, nothing to reconcile. The rename is atomic, so the key file
    /// is always whole: the retired key or the rotated-in one, never a
    /// torn write. The PG is frozen at genesis and is unaffected.
    ///
    /// This persists the chain and key file only. It does NOT refresh the
    /// running process's live signing identity — the in-memory
    /// `AppState.identity` that login and token issuance read — which stays
    /// on the retired key until the process reloads it from the file (on a
    /// fresh boot, or via [`AppState::rotate_signing_key`](crate::AppState::rotate_signing_key)
    /// on an owned `AppState`).
    pub async fn rotate(
        &self,
        engine: &ServerEngine,
        new_keypair: &coz::KeyPair,
    ) -> Result<(), ServerPrincipalError> {
        self.rotate_through(engine, new_keypair, RotationStep::Promoted)
            .await
    }

    /// [`rotate`](Self::rotate), stopping after `stop` as if the process
    /// died there. The seam crash-recovery tests use: a real crash cannot
    /// be scheduled between two statements of one call.
    pub async fn rotate_through(
        &self,
        engine: &ServerEngine,
        new_keypair: &coz::KeyPair,
        stop: RotationStep,
    ) -> Result<(), ServerPrincipalError> {
        // The current active key is whatever the signing-key file holds now
        // — the genesis key on the first rotation, the previously rotated-in
        // key on later ones.
        let current = ServerIdentity::load_from_path(&self.signing_key_path)?;
        let alg = current.alg().name();

        // Detached: the commit is built on a copy over an in-memory log,
        // and reaches the engine's log only through `submit_commit` below.
        let mut principal = engine
            .at_tip(&self.pg)
            .await?
            .ok_or_else(|| ServerPrincipalError::ChainMissing(self.pg.clone()))?
            .detach()
            .await?;

        // Never ahead of the wall clock and never behind the chain's tip.
        let tip = engine
            .get_tip(&self.pg)
            .await?
            .ok_or_else(|| ServerPrincipalError::ChainMissing(self.pg.clone()))?;
        let now = super::dated_after(tip.last_updated);

        let signer_tmb = identity_thumbprint(&current)?;
        let signer_tmb_b64 = Base64UrlUnpadded::encode_string(signer_tmb.as_bytes());

        let new_tmb = new_keypair
            .alg
            .compute_thumbprint(&new_keypair.pub_bytes)
            .ok_or_else(|| ServerPrincipalError::Signing(new_keypair.alg.name().to_string()))?;
        let new_tmb_b64 = Base64UrlUnpadded::encode_string(new_tmb.as_bytes());
        let new_key = cyphr::Key::from_pub_key(
            new_keypair.alg.name().to_string(),
            new_keypair.pub_bytes.clone(),
        )?
        .with_first_seen(now);

        let pay = cyphr::replay::canonical_pay(&mut json!({
            "alg": alg,
            "id": new_tmb_b64,
            "now": now,
            "tmb": signer_tmb_b64,
            "typ": format!("{CHAIN_AUTHORITY}/{}", cyphr::parsed_coz::typ::KEY_REPLACE),
        }))?;
        let (sig, czd) = sign_pay(&current, &pay)?;

        let mut scope = principal.begin_commit();
        scope.verify_and_apply(&pay, &sig, czd, Some(new_key))?;
        // The replace retires the current key, which signs nothing after it
        // (SPEC 6.3): the key it introduced closes the commit.
        let commit = scope
            .finalize_with_software(
                &cyphr::signer::SoftwareSigner::new(
                    new_keypair.alg.name(),
                    &new_keypair.prv_bytes,
                    &new_keypair.pub_bytes,
                    &new_tmb,
                ),
                now,
                CHAIN_AUTHORITY,
            )
            .await?;
        let cc_blob = serde_json::to_vec(commit.commit_tx().0[0].raw())?;
        let kr_blob = raw_blob(&pay, &sig)?;
        let bundle = WireBundle {
            txs: vec![vec![kr_blob], vec![cc_blob]],
            keys: vec![KeyEntry {
                alg: new_keypair.alg.name().to_string(),
                pub_key: Base64UrlUnpadded::encode_string(&new_keypair.pub_bytes),
                tmb: new_tmb_b64,
                tag: None,
                now: None,
            }],
            ..WireBundle::default()
        };

        super::stage_key_file(&self.signing_key_path, new_keypair)?;
        if stop == RotationStep::Staged {
            return Ok(());
        }

        let commit = bundle.decode_commit().map_err(EngineError::from)?;
        engine
            .submit_commit(
                &self.pg,
                Some(Genesis::Disclosed(vec![self.genesis_key.clone()])),
                &commit,
            )
            .await?;
        if stop == RotationStep::Committed {
            return Ok(());
        }

        // The retired key must not remain on disk, or a later boot would
        // load an inactive key and refuse to start.
        super::promote_staged_key(&self.signing_key_path)?;

        Ok(())
    }
}

/// The principals the key `tmb` is the server's own in: how many of the
/// principals that list it have it closing one of their commits, and which
/// of those have it active at their own tip, judged at the time the chain
/// last moved, not the wall clock, since a commit may be dated after it (a
/// rotation is dated one second past the tip it extends).
///
/// Listing a key proves nothing: `key/create` is signed by an existing key
/// and names the new one only by `id`, so anyone can add the server's public
/// key to a principal of their own. A commit is closed by a coz signed by
/// its signer, which takes the private key, so only a principal the key has
/// closed a commit of can be the server's.
async fn active_holders(
    engine: &ServerEngine,
    tmb: &coz::Thumbprint,
) -> Result<(usize, Vec<PrincipalGenesis>), ServerPrincipalError> {
    let mut candidates = 0;
    let mut active = Vec::new();
    for pg in engine.key_holders(&tmb.to_b64()).await? {
        let (Some(principal), Some(tip)) = (engine.at_tip(&pg).await?, engine.get_tip(&pg).await?)
        else {
            return Err(ServerPrincipalError::ChainMissing(pg));
        };
        let closed = principal.commits().any(|commit| {
            commit
                .commit_tx()
                .0
                .iter()
                .any(|coz| coz.arrow().is_some() && coz.coz().signer() == tmb)
        });
        if !closed {
            continue;
        }
        candidates += 1;
        if principal.authorize(tmb, tip.last_updated).is_ok() {
            active.push(pg);
        }
    }
    Ok((candidates, active))
}

/// Sign a canonical pay with `identity`, returning the signature and its
/// coz digest.
fn sign_pay(
    identity: &ServerIdentity,
    pay: &[u8],
) -> Result<(Vec<u8>, coz::Czd), ServerPrincipalError> {
    let alg = identity.alg().name();
    let (sig, _) = identity
        .sign(pay)
        .ok_or_else(|| ServerPrincipalError::Signing(alg.to_string()))?;
    let czd = cyphr::parsed_coz::compute_czd(pay, &sig, alg)
        .ok_or_else(|| ServerPrincipalError::Signing(alg.to_string()))?;
    Ok((sig, czd))
}

/// The thumbprint of the server's current signing key.
fn identity_thumbprint(identity: &ServerIdentity) -> Result<coz::Thumbprint, ServerPrincipalError> {
    identity
        .alg()
        .compute_thumbprint(identity.pub_key())
        .ok_or_else(|| ServerPrincipalError::Signing(identity.alg().name().to_string()))
}

/// Build the sole genesis key from the server's signing identity.
fn genesis_key_from_identity(
    identity: &ServerIdentity,
) -> Result<cyphr::Key, ServerPrincipalError> {
    let key = cyphr::Key::new(
        identity.alg().name().to_string(),
        identity_thumbprint(identity)?,
        identity.pub_key().to_vec(),
    )
    .map_err(|_| ServerPrincipalError::Signing(identity.alg().name().to_string()))?;
    Ok(key.with_first_seen(GENESIS_FIRST_SEEN))
}

/// Construct and sign the genesis commit of a single-key explicit genesis
/// (SPEC 5.2: key/create of the genesis key, principal/create,
/// commit/create), returning the PG and the wire bundle ready for
/// `submit_commit`. The bundle's `keys` disclose the key the key/create
/// names, so the genesis is readable from the record alone (I1).
async fn build_genesis(
    identity: &ServerIdentity,
    genesis_key: &cyphr::Key,
) -> Result<(PrincipalGenesis, WireBundle), ServerPrincipalError> {
    let alg = identity.alg().name();
    let tmb_b64 = Base64UrlUnpadded::encode_string(genesis_key.tmb().as_bytes());

    let mut client = cyphr::Principal::implicit(genesis_key.clone()).await?;
    let signer = identity.signer();
    // A key is unknown before the commit that adds it, so the commit is dated
    // at the wall clock and its txs one second back: the key then answers for
    // every statement a peer verifies. The PG does not depend on timestamps.
    let commit_now = super::dated_after(0);
    let now = commit_now - 1;
    let mut scope = client.begin_commit();
    let creates = scope
        .create_genesis_keys(signer, &[], now, CHAIN_AUTHORITY)
        .await?;
    // The PG is the state the genesis key's own `key/create` reaches —
    // independent of timestamps, so it is the same every time this key
    // bootstraps.
    let pg = scope.genesis_id().await?;
    let pc_pay = cyphr::replay::canonical_pay(&mut json!({
        "alg": alg,
        "id": pg,
        "now": now,
        "tmb": tmb_b64,
        "typ": format!("{CHAIN_AUTHORITY}/{}", cyphr::parsed_coz::typ::PRINCIPAL_CREATE),
    }))?;
    let (pc_sig, _) = identity
        .sign(&pc_pay)
        .ok_or_else(|| ServerPrincipalError::Signing(alg.to_string()))?;
    let pc_czd = cyphr::parsed_coz::compute_czd(&pc_pay, &pc_sig, alg)
        .ok_or_else(|| ServerPrincipalError::Signing(alg.to_string()))?;

    scope.verify_and_apply(&pc_pay, &pc_sig, pc_czd, None)?;
    let commit = scope
        .finalize_with_software(signer, commit_now, CHAIN_AUTHORITY)
        .await?;

    let mut txs = creates
        .iter()
        .map(|coz| serde_json::to_vec(coz).map(|b| vec![b]))
        .collect::<Result<Vec<_>, _>>()?;
    txs.push(vec![raw_blob(&pc_pay, &pc_sig)?]);
    txs.push(vec![serde_json::to_vec(commit.commit_tx().0[0].raw())?]);
    let bundle = WireBundle {
        txs,
        keys: vec![KeyEntry::of(genesis_key)],
        ..WireBundle::default()
    };
    Ok((pg, bundle))
}

/// Assemble a wire coz blob (`{pay, sig}`) as `submit_commit` parses it.
fn raw_blob(pay_bytes: &[u8], sig: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    let pay: serde_json::Value = serde_json::from_slice(pay_bytes)?;
    let mut obj = serde_json::Map::new();
    obj.insert("pay".to_string(), pay);
    obj.insert(
        "sig".to_string(),
        json!(Base64UrlUnpadded::encode_string(sig)),
    );
    serde_json::to_vec(&serde_json::Value::Object(obj))
}
