//! MSS API route handlers.
//!
//! Each handler extracts request parameters, delegates to the
//! [`StorageEngine`], and converts the result into an HTTP response.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use cyphr::PrincipalGenesis;
use cyphr_storage::index::types::TipState;
use serde::{Deserialize, Serialize};

use crate::envelope::Envelope;
use crate::error::{AppError, AppJson, AppQuery};
use crate::{AppState, receipt};

// ========================================================================
// Request types
// ========================================================================

/// Query parameters of the routes that name a principal by its PG.
#[derive(Debug, Deserialize)]
pub struct PgQuery {
    /// Principal genesis identifier (tagged digest).
    pub pg: PrincipalGenesis,
}

/// Query parameters for `GET /tip`: exactly one of `pg` and `pr`. They are
/// selectors of a request, not claims a peer makes; the handler refuses a
/// request that names neither or both.
#[derive(Debug, Deserialize)]
pub struct TipQuery {
    /// The principal by its genesis identifier (tagged digest), query
    /// parameter `pg`.
    #[serde(rename = "pg")]
    genesis: Option<PrincipalGenesis>,
    /// The principal that held a principal root, tagged (SPEC 13).
    pr: Option<String>,
}

/// Query parameters for `GET /revoked`.
#[derive(Debug, Deserialize)]
pub struct RevokedQuery {
    /// Comma-separated base64url thumbprints.
    pub tmbs: String,
}

/// Response for `GET /revoked`.
#[derive(Debug, Serialize)]
pub struct RevokedResponse {
    /// The self-signed revoke envelope (`{pay, sig, keys}`) of each asked
    /// key this server holds one for; keys it holds none for are absent.
    pub revoked: Vec<serde_json::Value>,
}

/// Request body for `POST /resync` (SPEC 15.8 item 2): a resync proof of
/// possession and, when the asserted tip may not be held here, the line of
/// commits from a held commit up to it.
#[derive(Debug, Serialize, Deserialize)]
pub struct ResyncRequest {
    /// Principal genesis identifier.
    pub principal_id: PrincipalGenesis,
    /// The `resync/create` coz, `{pay, sig}`: `pay.id` is the asserted
    /// tip's Principal Root, signed by a key active at that tip.
    pub coz: serde_json::Value,
    /// The commits from a held commit up to the asserted tip, each in the
    /// wire form of a push bundle. Optional: a tip the server holds needs
    /// none. A line is verified as pushed commits are.
    #[serde(default)]
    pub line: Vec<cyphr::replay::WireBundle>,
}

/// Response for `POST /resync`.
#[derive(Debug, Serialize)]
pub struct ResyncResponse {
    /// The principal's storage key.
    pub principal_id: PrincipalGenesis,
    /// The asserted tip's PR.
    pub id: String,
    /// `false` when a proof for this tip was already held.
    pub stored: bool,
    /// The proof made the line it asserts the principal's chain.
    pub promoted: bool,
}

/// Query parameters for `GET /resync`.
#[derive(Debug, Deserialize)]
pub struct ResyncQuery {
    /// Principal genesis identifier.
    pub pg: PrincipalGenesis,
}

/// Response for `GET /resync`.
#[derive(Debug, Serialize)]
pub struct ResyncsResponse {
    /// The resync proof (`{pay, sig}`) held for each asserted tip of the
    /// principal.
    pub resyncs: Vec<serde_json::Value>,
}

/// Most keys one `GET /revoked` may name.
const MAX_REVOKED_ASKS: usize = 128;

/// Query parameters for `GET /patch`.
#[derive(Debug, Deserialize)]
pub struct PatchQuery {
    /// Principal genesis identifier.
    pub pg: PrincipalGenesis,
    /// Resync anchor: a tagged content digest (spec author's #140; the anchor root
    /// is PR). Raw string here -- the `patch` handler parses it into a
    /// [`cyphr::state::TaggedDigest`] and refuses a malformed value with the
    /// app's JSON error envelope, matching the `GET /e/{digest}` handler's
    /// precedent. Omit to resync from genesis. Sequence is never accepted
    /// here (sequence is metadata, not a trust anchor).
    pub from: Option<String>,
    /// End sequence (inclusive). Omit for tip.
    pub to: Option<u64>,
}

/// Request body for `POST /push`: the principal and one bundle in the
/// SPEC 4.6.2 wire form, `{principal_id, txs, keys, actions}`.
///
/// `txs` holds the commit's transactions, each an array of `{pay, sig}`
/// coz objects, the commit
/// transaction last; `keys` the public keys its key-introducing cozies
/// name; `actions` data actions recorded before the transactions. A bundle
/// of `actions` alone records them and forms no commit.
#[derive(Debug, Serialize)]
pub struct PushRequest {
    /// Principal genesis identifier.
    pub principal_id: PrincipalGenesis,
    /// The session's bearer token, for a request that cannot carry an
    /// `Authorization` header (the Noise transport has none). A header, if
    /// both are present, wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The commit this bundle extends, for a bundle that extends a rival
    /// line root the server does not hold and whose quota refused (the
    /// `branch_limit` answer): the root and the bundle are one offer, kept
    /// both or neither. Optional and additive; the same wire form as the
    /// bundle, without `principal_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<cyphr::replay::WireBundle>,
    /// The bundle.
    #[serde(flatten)]
    pub bundle: cyphr::replay::WireBundle,
}

/// `principal_id`, `token` and `parent` of a push body: the members that
/// are not the bundle.
#[derive(Deserialize)]
struct PushHead {
    principal_id: PrincipalGenesis,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    parent: Option<cyphr::replay::WireBundle>,
}

impl<'de> Deserialize<'de> for PushRequest {
    /// The body is read twice, as the head and as the bundle, from its
    /// received text: a flattened bundle would be buffered first, and a
    /// buffered coz no longer holds the pay bytes that were sent.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        let head: PushHead = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        let bundle = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        Ok(Self {
            principal_id: head.principal_id,
            token: head.token,
            parent: head.parent,
            bundle,
        })
    }
}

// ========================================================================
// Response types
// ========================================================================

/// Response for `GET /tip`.
#[derive(Debug, Serialize)]
pub struct TipResponse {
    pub principal_id: PrincipalGenesis,
    pub pr: String,
    /// `null` for a Dead principal that holds no data.
    pub sr: Option<String>,
    /// `null` for a Dead principal.
    pub ar: Option<String>,
    /// Current Commit Root; `null` if no commit has populated the EML log
    /// yet, matching the signed statement's `roots.cr` (#147).
    /// `docs/specs/http-envelope.md` `[envelope-r-cr]`.
    pub cr: Option<String>,
    pub commit_id: String,
    pub commit_count: u64,
    /// The principal's root at its last commit, `{size, pr}`: what a thin
    /// client pins and `GET /proof` certificates are checked against. The
    /// server's claim; a client that has not pinned it by other means learns
    /// no more from it than what the server says.
    pub root: Option<cyphr::proof::Root>,
    pub last_updated: i64,
    pub now: i64,
}

/// Response for `GET /tip` while the principal is in Error (SPEC 15.5):
/// no single tip, but the fork point and each head (SPEC 15.7.1).
/// The Active answer is [`TipResponse`], which has no `state`.
#[derive(Debug, Serialize)]
pub struct ErrorTipResponse {
    /// Always `"error"`.
    pub state: &'static str,
    pub principal_id: PrincipalGenesis,
    pub fork_point: cyphr_storage::engine::ForkPoint,
    pub heads: Vec<HeldHeadResponse>,
    pub now: i64,
}

/// One head of [`ErrorTipResponse`].
#[derive(Debug, Serialize)]
pub struct HeldHeadResponse {
    pub commit_id: String,
    pub sequence: u64,
    /// When this server first stored the commit (Unix seconds).
    pub held_since: i64,
}

/// Response for `GET /branches`.
#[derive(Debug, Serialize)]
pub struct BranchesResponse {
    pub branches: Vec<cyphr_storage::engine::BranchTip>,
}

/// Response for `GET /evidence`.
#[derive(Debug, Serialize)]
pub struct EvidenceResponse {
    pub items: Vec<serde_json::Value>,
}

/// A single commit entry in a patch response: its metadata and its bundle
/// in the push wire form (`txs`, `keys`).
#[derive(Debug, Serialize)]
pub struct PatchEntryResponse {
    pub commit_id: String,
    pub sequence: u64,
    pub pr: String,
    /// The commit's bundle, grouped by transaction as accepted.
    #[serde(flatten)]
    pub bundle: cyphr::replay::CommitWire,
}

/// Response for `GET /patch`.
#[derive(Debug, Serialize)]
pub struct PatchResponseBody {
    pub principal_id: PrincipalGenesis,
    pub entries: Vec<PatchEntryResponse>,
    /// Every action-only bundle held (SPEC 4.8.1): actions hold no chain
    /// position, so they are served whatever range the commits cover.
    pub actions: Vec<PatchActionsResponse>,
    /// While the principal is in Error: where the branches part. `entries`
    /// then end below it. Absent while Active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork_point: Option<cyphr_storage::engine::ForkPoint>,
    /// While in Error: each branch from the fork point to its head.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches: Option<Vec<PatchBranchResponse>>,
}

/// One branch in a patch response.
#[derive(Debug, Serialize)]
pub struct PatchBranchResponse {
    pub head: String,
    /// Whether this is the head of the chain the server's index serves, as
    /// `/branches` marks it: the chain `/evidence` items are stated against.
    pub canonical: bool,
    pub entries: Vec<PatchEntryResponse>,
}

/// One action-only bundle in a patch response.
#[derive(Debug, Serialize)]
pub struct PatchActionsResponse {
    /// The coz objects (SPEC 4.6.2), as received.
    #[serde(serialize_with = "cyphr::replay::coz_list::serialize")]
    pub blobs: Vec<Vec<u8>>,
}

impl PatchActionsResponse {
    fn of(a: cyphr_storage::engine::PatchActions) -> Self {
        Self { blobs: a.blobs }
    }
}

/// Response for `POST /push`.
#[derive(Debug, Serialize)]
pub struct PushResponse {
    /// BLAKE3 addresses of stored blobs, each `BLAKE3:<b64ut>`.
    pub blob_hashes: Vec<String>,
    /// The accepted commit's id -- a push client previously had no way to
    /// learn this without a follow-up `/tip` read.
    pub commit_id: String,
    /// The accepted commit's 0-indexed position (the
    /// post-state commit count minus one).
    pub sequence: u64,
    /// The post-state roots, nested to mirror the same shape a signed
    /// commit receipt's `roots` claim carries (`docs/specs/receipts.md`),
    /// so an attestor's push claims can be compared against this payload
    /// claim-by-claim.
    pub roots: PushRoots,
}

/// Post-commit roots on a push response, mirroring
/// [`crate::receipt::Roots`]'s wire shape.
#[derive(Debug, Serialize)]
pub struct PushRoots {
    pub pr: String,
    pub sr: Option<String>,
    pub ar: Option<String>,
    /// `null` for no commit root yet, as in the receipt's `roots.cr`.
    pub cr: Option<String>,
}

/// Response for `POST /revoke` -- acknowledgement that a self-signed naked
/// revoke was accepted and the key recorded dead (SPEC §6.4). The death
/// record is server-local truth, not a trust object a client replays, so the
/// acknowledgement is unsigned regardless of attestor status (see the
/// handler).
#[derive(Debug, Serialize)]
pub struct RevokeResponse {
    /// The revoked key's thumbprint, base64url -- now dead globally.
    pub revoked_tmb: String,
    /// Always true on a 2xx: the revoked key was durably recorded dead.
    pub recorded: bool,
}

/// The server's genesis key, published as a trustless HINT for offline
/// verification (`docs/specs/server-identity.md`'s TOFU story): a client
/// reconstructs `Genesis::Disclosed` from it and re-derives the PG,
/// trusting the hint only once that derivation matches the pinned `pg` --
/// never on discovery's say-so alone. Nested under `genesis` so these
/// fields are unambiguously distinct from [`IdentityResponse::Attestor`]'s
/// CURRENT-key fields, which describe whichever key is active right now
/// and may differ from the genesis key after a rotation.
#[derive(Debug, Serialize)]
pub struct GenesisKeyInfo {
    pub alg: String,
    #[serde(rename = "pub")]
    pub pub_key: String,
    pub tmb: String,
    pub first_seen: i64,
}

/// Response for `GET /server` — the server's identity/capability
/// discovery payload (`docs/specs/server-identity.md`).
///
/// Internally tagged by `tier` so a client reads capability level
/// structurally, the same discipline the envelope's `statement.kind`
/// uses: `repository` carries no identity-shaped fields at all rather
/// than empty strings a client could mis-parse as attestation.
#[derive(Debug, Serialize)]
#[serde(tag = "tier", rename_all = "lowercase")]
pub enum IdentityResponse {
    /// A keyed, bootstrapped server: the stable Principal Genesis, the
    /// CURRENT signing key's algorithm, public key, and thumbprint (all
    /// base64url except `alg`), and the GENESIS key hint offline
    /// verification replays the chain from.
    Attestor(KeyedIdentity),
    /// A read-only witness server syncing from an authority. A keyed one
    /// also states the principal it is, as an attestor does, so a peer can
    /// pin it.
    Witness {
        mode: String,
        now: i64,
        #[serde(flatten, skip_serializing_if = "Option::is_none")]
        identity: Option<KeyedIdentity>,
    },
    /// No established, servable chain to pin: no signing key configured,
    /// or a keyed process whose principal has not been bootstrapped.
    Repository,
}

/// What a keyed server states about itself in `/server`: the principal it
/// is, the current signing key, and the genesis key hint a peer re-derives
/// the principal from (trusted for nothing until it does).
#[derive(Debug, Serialize)]
pub struct KeyedIdentity {
    pub pg: PrincipalGenesis,
    pub alg: String,
    #[serde(rename = "pub")]
    pub pub_key: String,
    pub tmb: String,
    pub genesis: GenesisKeyInfo,
}

// ========================================================================
// Handlers
// ========================================================================

/// A read of `principal_id`: fetch it from the configured peers first when
/// the node is set to (`[gossip] fetch_on_read`, on for a witness).
async fn fetch_on_read(state: &Arc<AppState>, principal_id: &PrincipalGenesis) {
    crate::gossip::fetch_on_read(state, principal_id).await;
}

/// The principal a `/tip` request names: its `pg`, or the principal a `pr`
/// locates (a PG, or a PR the principal held; one the node does not hold
/// or two principals hold is not found, SPEC 13).
async fn tip_principal(
    state: &Arc<AppState>,
    query: TipQuery,
) -> Result<PrincipalGenesis, AppError> {
    match (query.genesis, query.pr) {
        (Some(pg), None) => Ok(pg),
        (None, Some(pr)) => state
            .engine
            .principal_named(&pr)
            .await
            .map_err(AppError::engine)?
            .ok_or_else(|| AppError::not_found(format!("no principal named {pr}"))),
        _ => Err(AppError::bad_request(
            "exactly one of `pg` and `pr` is required",
        )),
    }
}

/// `GET /tip?pg=<PG>` or `GET /tip?pr=<principal root>` — current principal state.
#[tracing::instrument(skip(state))]
pub async fn tip(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<TipQuery>,
) -> Result<impl IntoResponse, AppError> {
    let located = tip_principal(&state, query).await?;
    fetch_on_read(&state, &located).await;

    let tip = state
        .engine
        .get_tip(&located)
        .await
        .map_err(AppError::engine)?;

    let t = tip.ok_or_else(|| AppError::not_found(format!("principal {located} not found")))?;

    // In Error no commit is the tip (SPEC 15.5): the answer is the fork and
    // its heads, and nothing canonical is attested.
    //
    // An index that cannot say is a failure to answer, never a fall back
    // to the tip it may have corrupted.
    if let Some(error) = state
        .engine
        .error_state(&located)
        .await
        .map_err(|e| AppError::internal(format!("fork state unreadable from the index: {e}")))?
    {
        return Ok(error_tip(&state, &t.principal_id, error)
            .await
            .into_response());
    }

    // The tip reported is the tip attested: the roots signed are those of
    // the commit it names, whatever has landed since.
    let coz = sign_tip_attestation(&state, &t).await?;
    let root = proving_log(&state, &t).await?.root_at(t.commit_count);

    let payload = TipResponse {
        principal_id: t.principal_id.clone(),
        pr: t.pr.clone(),
        sr: t.sr.clone(),
        ar: t.ar.clone(),
        cr: t.cr.clone(),
        commit_id: t.commit_id.clone(),
        commit_count: t.commit_count,
        root,
        last_updated: t.last_updated,
        now: crate::auth::server_now(),
    };

    match coz {
        Some(coz) => Ok(Json(Envelope::signed(payload, coz)).into_response()),
        None => Ok(Json(Envelope::unsigned(payload)).into_response()),
    }
}

/// The `/tip` answer for a principal in Error: the engine's fork point and
/// heads, with the attestor's `held` statement over them. A statement
/// that cannot be signed degrades the answer to unsigned, as a tip report
/// does.
async fn error_tip(
    state: &Arc<AppState>,
    principal_id: &PrincipalGenesis,
    error: cyphr_storage::engine::ErrorState,
) -> Json<Envelope<ErrorTipResponse>> {
    let now = crate::auth::server_now();
    let pg = principal_id.clone();
    let coz = held_statement(state, principal_id, &error).await;
    let payload = ErrorTipResponse {
        state: "error",
        principal_id: pg,
        fork_point: error.fork_point,
        heads: error
            .heads
            .into_iter()
            .map(|h| HeldHeadResponse {
                commit_id: h.commit_id,
                sequence: h.sequence,
                held_since: h.held_since,
            })
            .collect(),
        now,
    };
    match coz {
        Some(coz) => Json(Envelope::signed(payload, coz)),
        None => Json(Envelope::unsigned(payload)),
    }
}

/// The attestor's signed held statement over `error`, `None` without a
/// signer or when it cannot be signed (logged).
async fn held_statement(
    state: &Arc<AppState>,
    principal_id: &PrincipalGenesis,
    error: &cyphr_storage::engine::ErrorState,
) -> Option<coz::CozJson> {
    let signer = state.attestor_signer()?;
    let pg = principal_id;
    let claims: Vec<receipt::HeldClaim> = error
        .heads
        .iter()
        .map(|h| receipt::HeldClaim {
            commit_id: h.commit_id.clone(),
            sequence: h.sequence,
            held_since: h.held_since,
        })
        .collect();
    match receipt::held_report(
        signer.as_ref(),
        crate::auth::server_now(),
        pg,
        &error.fork_point,
        &claims,
    )
    .await
    {
        Ok(coz) => Some(coz),
        Err(reason) => {
            tracing::warn!(
                principal = %principal_id,
                %reason,
                "held statement could not be signed; answering unsigned"
            );
            None
        },
    }
}

/// `GET /branches?pg=<PG>` -- every branch head the store holds for the
/// principal: its canonical tip and each retained rival, a commit that
/// verified at its `pre` but took a position the chain already held.
///
/// A fork is evidence the store keeps, never a state it merges (I2): the
/// push that produced a rival was refused (409), and `/tip` still reports
/// the canonical chain alone. Exactly one entry is `canonical`.
#[tracing::instrument(skip(state))]
pub async fn branches(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<PgQuery>,
) -> Result<impl IntoResponse, AppError> {
    fetch_on_read(&state, &query.pg).await;

    let branches = state
        .engine
        .list_branches(&query.pg)
        .await
        .map_err(AppError::engine)?;
    Ok(Json(Envelope::unsigned(BranchesResponse { branches })))
}

/// Query parameters for `GET /proof`.
#[derive(Debug, Deserialize)]
pub struct ProofQuery {
    /// Principal genesis identifier.
    pub pg: PrincipalGenesis,
    /// The size, in commits, of the log the claim is about. Raw string,
    /// parsed in the handler so a malformed value is refused with the app's
    /// JSON error envelope. Asked for, never defaulted to the tip.
    pub size: String,
    /// `member:<index>` or `extends:<from>`.
    pub claim: String,
}

type LogStorage = cyphr_blob_fjall::storage_fjall::FjallStorage;

/// The tip of a principal that has one log to prove against: 404 for an
/// unknown principal, 409 for one in Error (SPEC 15.5).
async fn provable_tip(state: &Arc<AppState>, pr: &PrincipalGenesis) -> Result<TipState, AppError> {
    fetch_on_read(state, pr).await;
    let t = state
        .engine
        .get_tip(pr)
        .await
        .map_err(AppError::engine)?
        .ok_or_else(|| AppError::not_found(format!("principal {pr} not found")))?;
    if state
        .engine
        .error_state(pr)
        .await
        .map_err(|e| AppError::internal(format!("fork state unreadable from the index: {e}")))?
        .is_some()
    {
        return Err(AppError::conflict(format!(
            "principal {pr} is in Error: it has no single log to prove against"
        )));
    }
    Ok(t)
}

/// The principal of `t` at its tip, over the engine's own commit log, to
/// prove from. Read from the state the engine keeps; a principal with none
/// (after a restart or an eviction) is replayed once and kept, so asking
/// over and over costs one replay, not one each.
async fn proving_log(
    state: &Arc<AppState>,
    t: &TipState,
) -> Result<cyphr_storage::engine::AtTip<LogStorage>, AppError> {
    state
        .engine
        .at_tip(&t.principal_id)
        .await
        .map_err(AppError::engine)?
        .ok_or_else(|| AppError::not_found(format!("principal {} not found", t.principal_id)))
}

/// A bound on a count in a proof request, parsed from `raw`.
fn proof_count(what: &str, raw: &str) -> Result<u64, AppError> {
    raw.parse()
        .map_err(|_| AppError::bad_request(format!("{what} must be a commit count, got {raw:?}")))
}

/// What `GET /proof` is asked to certify, parsed from its `claim`.
enum ProofClaim {
    Member(u64),
    Extends(u64),
}

fn parse_claim(raw: &str) -> Result<ProofClaim, AppError> {
    let bad = || {
        AppError::bad_request(format!(
            "claim must be member:<index> or extends:<from>, got {raw:?}"
        ))
    };
    let mut parts = raw.splitn(2, ':');
    let (Some(kind), Some(arg)) = (parts.next(), parts.next()) else {
        return Err(bad());
    };
    match kind {
        "member" => Ok(ProofClaim::Member(arg.parse().map_err(|_| bad())?)),
        "extends" => Ok(ProofClaim::Extends(arg.parse().map_err(|_| bad())?)),
        _ => Err(bad()),
    }
}

/// `GET /proof?pg=<PG>&size=<n>&claim=<claim>` -- the certificate that a
/// claim holds of the log of the principal's first `n` commits (SPEC 4.4),
/// whatever algorithm the commits involved were made under:
///
/// - `member:<i>`: the commit at position `i` is in it; the answer also carries that commit's
///   `bundle`, which the asker needs to compute the transaction root the certificate is checked
///   against;
/// - `extends:<from>`: it extends the log of the first `from` commits, to the head `GET /tip`'s
///   `root` reports;
///
/// The payload is `{certificate}` (and `bundle` for `member:`) and nothing
/// else; the size is asked for. The asker checks the certificate against an
/// anchor it built itself (`cyphr::proof::verify`). What a thin client can
/// establish is only that the log it pinned contains or precedes what it
/// asked about; that its pinned root is the principal's current one needs a
/// witness, which this route is not.
///
/// An unknown or unparsable claim is a 400. A claim the log does not answer
/// is a 422: an index or size past it, or a log whose last commit left the
/// principal with no keys and no data (so its root has no state root to
/// open). A
/// store that cannot be read is the server's, a 5xx. A principal in Error
/// has no single log (SPEC 15.5) and is a 409.
#[tracing::instrument(skip(state))]
pub async fn proof(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<ProofQuery>,
) -> Result<impl IntoResponse, AppError> {
    let size = proof_count("size", &query.size)?;
    let asked = parse_claim(&query.claim)?;
    let t = provable_tip(&state, &query.pg).await?;
    let log = proving_log(&state, &t).await?;
    let held = |i: u64| {
        usize::try_from(i)
            .ok()
            .and_then(|i| log.commit_at(i))
            .ok_or_else(|| AppError::unprocessable(format!("the log holds no commit {i}")))
    };
    let (claim, bundle) = match asked {
        ProofClaim::Member(index) => {
            let bundle = cyphr::replay::CommitWire::of_commit(held(index)?)
                .map_err(|e| AppError::internal(format!("a held commit is no commit: {e}")))?;
            (
                cyphr::proof::Claim::Member {
                    index,
                    commit: bundle.clone(),
                },
                Some(bundle),
            )
        },
        ProofClaim::Extends(from) => {
            let head = log.root_at(size).ok_or_else(|| {
                AppError::unprocessable(format!("the log holds no root at size {size}"))
            })?;
            (
                cyphr::proof::Claim::Extends {
                    from,
                    head: head.pr,
                },
                None,
            )
        },
    };
    let certificate = log.prove(size, &claim).await.map_err(|e| match &e {
        cyphr::proof::ProveError::Question(_) => AppError::unprocessable(e.to_string()),
        _ => AppError::internal(e.to_string()),
    })?;
    let mut payload = serde_json::json!({
        "certificate": serde_json::to_value(&certificate)
            .map_err(|e| AppError::internal(format!("certificate not encoded: {e}")))?,
    });
    if let Some(bundle) = bundle {
        payload["bundle"] = serde_json::to_value(&bundle)
            .map_err(|e| AppError::internal(format!("bundle not encoded: {e}")))?;
    }
    Ok(Json(Envelope::unsigned(payload)))
}

/// `GET /evidence?pg=<PG>` -- every principal fork the store holds
/// evidence of, each item self-describing and checkable offline.
///
/// An item is `{kind: "principal-fork", pg, height, pre, a, b}`: two
/// distinct commits (`a`, `b`, each a bundle in the push wire form) that both
/// verify against the principal's state at `pre`, the Principal Root after
/// commit `height - 1` (`null` at height 0). One of the two is the
/// canonical commit at `height`. A verifier replays the principal's chain
/// to `height`, checks its root is `pre`, and replays each commit from
/// there (`cyphr_net::evidence`); no server signature takes part, so
/// nothing here asks to be believed (arch-evidence-is-portable).
///
/// Only forks of principals are served: the server keeps no peer
/// equivocation evidence, which a client assembles from signed statements
/// it collected itself. A principal never forked answers an empty list.
#[tracing::instrument(skip(state))]
pub async fn evidence(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<PgQuery>,
) -> Result<impl IntoResponse, AppError> {
    fetch_on_read(&state, &query.pg).await;

    let (principal, forks) = state
        .engine
        .fork_evidence(&query.pg)
        .await
        .map_err(AppError::engine)?;
    let pg = principal;
    let items = forks
        .iter()
        .map(|f| {
            serde_json::json!({
                "kind": "principal-fork",
                "pg": pg,
                "height": f.sequence,
                "pre": f.pre,
                "a": f.canonical,
                "b": f.rival,
                "a_seen": f.canonical_seen,
                "b_seen": f.rival_seen,
            })
        })
        .collect();
    Ok(Json(Envelope::unsigned(EvidenceResponse { items })))
}

/// `GET /revoked?tmbs=<tmb>,<tmb>...`, each labelled `ALG:digest`, the naked
/// revokes this peer holds
/// for the named keys (SPEC 6.4).
///
/// A naked revoke mutates no chain, so a verifier that replays commits can
/// never learn of one from `/patch`; it asks here, for the keys its own
/// record holds. Each answer is the stored self-signed envelope, which the
/// reader re-verifies (`cyphr_net::verify_naked_revoke`): the peer is a
/// mirror of the revoke, not its authority.
#[tracing::instrument(skip(state))]
pub async fn revoked(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<RevokedQuery>,
) -> Result<impl IntoResponse, AppError> {
    let asked: Vec<&str> = query.tmbs.split(',').filter(|s| !s.is_empty()).collect();
    if asked.len() > MAX_REVOKED_ASKS {
        return Err(AppError::bad_request(format!(
            "at most {MAX_REVOKED_ASKS} keys per request, got {}",
            asked.len()
        )));
    }
    let mut revoked = Vec::new();
    for raw in asked {
        let tmb = raw.parse::<cyphr::state::TaggedDigest>().map_err(|e| {
            AppError::bad_request(format!(
                "`{raw}` is not a labelled thumbprint (ALG:digest): {e}"
            ))
        })?;
        if let Some(held) = state
            .engine
            .revoke_of(&coz::Thumbprint::from_bytes(tmb.as_bytes().to_vec()))
            .await
            .map_err(AppError::engine)?
        {
            revoked.push(
                serde_json::from_slice(&held.envelope)
                    .map_err(|_| AppError::internal("a held revoke is not JSON"))?,
            );
        }
    }
    Ok(Json(Envelope::unsigned(RevokedResponse { revoked })))
}

/// `POST /resync` -- a resync proof of possession (SPEC 13, 15.8 item 2)
/// for a tip, with the line up to it when this server may not hold it.
///
/// The proof is self-authenticating, signed by a key of the principal at
/// the tip it asserts, so the route needs no session. The engine decides
/// everything else ([`StorageEngine::submit_resync`]): where the fork
/// rule over what it holds, the proof included, is Active on the asserted
/// line, that line becomes the chain.
///
/// [`StorageEngine::submit_resync`]: cyphr_storage::engine::StorageEngine::submit_resync
#[tracing::instrument(skip(state, request), fields(principal_id = %request.principal_id))]
pub async fn resync(
    State(state): State<Arc<AppState>>,
    AppJson(request): AppJson<ResyncRequest>,
) -> Result<impl IntoResponse, AppError> {
    let proof = cyphr::resync::parse_resync(&request.coz)
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    let envelope = serde_json::to_vec(&request.coz)
        .map_err(|_| AppError::internal("resync proof does not serialize"))?;
    // The edge decodes the line once, each bundle as a commit.
    let line = request
        .line
        .iter()
        .map(|b| b.decode_commit().map_err(|e| AppError::engine(e.into())))
        .collect::<Result<Vec<_>, _>>()?;
    let receipt = state
        .engine
        .submit_resync(&request.principal_id, &proof, &envelope, &line)
        .await
        .map_err(AppError::engine)?;
    Ok((
        StatusCode::OK,
        Json(Envelope::unsigned(ResyncResponse {
            principal_id: receipt.principal_id,
            id: receipt.id,
            stored: receipt.stored,
            promoted: receipt.promoted,
        })),
    ))
}

/// `GET /resync?pg=<principal>` -- the resync proofs this peer holds for
/// the principal, one per asserted tip, as the `{pay, sig}` coz each
/// arrived in. A reader re-verifies each against the branch it holds
/// (`cyphr::resync::verify_resync`): the peer is a mirror of the proof,
/// not its authority.
#[tracing::instrument(skip(state))]
pub async fn resyncs(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<ResyncQuery>,
) -> Result<impl IntoResponse, AppError> {
    let mut resyncs = Vec::new();
    for held in state
        .engine
        .resyncs(&query.pg)
        .await
        .map_err(AppError::engine)?
    {
        resyncs.push(
            serde_json::from_slice(&held.envelope)
                .map_err(|_| AppError::internal("a held resync proof is not JSON"))?,
        );
    }
    Ok(Json(Envelope::unsigned(ResyncsResponse { resyncs })))
}

/// The accepted commit's 0-indexed sequence position: `commit_count`'s
/// checked predecessor (#98/#156). `commit_count == 0` can only mean a
/// desynchronized or corrupted tip -- `MemoryIndexer::index_commit`
/// computes `commit_count` as the chain's own length, so `get_tip` never
/// returns `0` for an existing principal today -- but nothing in the TYPE
/// enforces that invariant, so a caller-reachable zero is treated as an
/// internal error rather than trusted to never wrap a plain subtraction.
fn commit_sequence(commit_count: u64) -> Result<u64, AppError> {
    match commit_count {
        0 => Err(AppError::internal(
            "tip commit_count is zero: cannot derive sequence",
        )),
        n => Ok(n - 1),
    }
}

/// The roots of the commit tip `t` names, re-derived from the blob store
/// and required to agree with the index, so no statement attests a state
/// the chain does not hold.
///
/// The derivation is bounded to that commit
/// ([`StorageEngine::derive_roots_at`]) and, for a commit this process
/// admitted, already known: a commit landing after `t` was read cannot make
/// the two disagree, so a disagreement is a genuine index/chain divergence
/// (a 500), never a race to be waited out. The one exception, a fork
/// resolved under the read so that the chain no longer has that commit
/// there, is the caller's to retry: a 409.
///
/// [`StorageEngine::derive_roots_at`]: cyphr_storage::engine::StorageEngine::derive_roots_at
async fn attested_roots(state: &Arc<AppState>, t: &TipState) -> Result<receipt::Roots, AppError> {
    let derived = state
        .engine
        .derive_roots_at(t)
        .await
        .map_err(|e| AppError::internal(format!("attestation root re-derivation failed: {e}")))?
        .ok_or_else(|| {
            AppError::conflict(format!(
                "the chain of {} no longer holds commit {} at position {}: read the tip again",
                t.principal_id,
                t.commit_id,
                t.commit_count.saturating_sub(1)
            ))
        })?;

    if derived.pr != t.pr || derived.sr != t.sr || derived.ar != t.ar || derived.cr != t.cr {
        return Err(AppError::internal(format!(
            "attestation roots disagree with the index for commit {} of {}",
            t.commit_id, t.principal_id
        )));
    }
    Ok(receipt::Roots {
        pr: derived.pr,
        sr: derived.sr,
        ar: derived.ar,
        cr: derived.cr,
    })
}

/// Sign a tip-report attestation over an already-fetched tip state `t` --
/// the claim set `/tip` and `/patch` both need (identity, entry/root
/// binding, `now`), factored out so `/patch`'s envelope signing (K10) reuses
/// exactly `/tip`'s signing path rather than a second one. Returns `Ok(None)`
/// when the server holds no signing identity (the legacy unsigned path).
async fn sign_tip_attestation(
    state: &Arc<AppState>,
    t: &TipState,
) -> Result<Option<coz::CozJson>, AppError> {
    let Some(signer) = state.attestor_signer() else {
        return Ok(None);
    };

    let roots = attested_roots(state, t).await?;
    let sequence = commit_sequence(t.commit_count)?;
    // The tip is true whether or not the server could attest it: a signer
    // that cannot sign degrades the answer to unsigned, with the typed
    // reason in the log (it is not a wire field -- an unsigned statement
    // is unauthenticated, so a client cannot act on a reason it carries).
    match receipt::tip_report(
        signer.as_ref(),
        crate::auth::server_now(),
        &t.principal_id,
        sequence,
        t.commit_id.clone(),
        &roots,
        t.commit_count,
        t.last_updated,
    )
    .await
    {
        Ok(coz) => Ok(Some(coz)),
        Err(reason) => {
            tracing::warn!(
                principal = %t.principal_id,
                %reason,
                "tip attestation could not be signed; answering unsigned"
            );
            Ok(None)
        },
    }
}

/// The held statement an Error `/patch` carries, or `None` to serve it
/// unsigned (bounded range, no attestor, or a failure to sign).
async fn held_patch_statement(
    state: &Arc<AppState>,
    pr: &PrincipalGenesis,
    bounded: bool,
) -> Option<coz::CozJson> {
    if bounded {
        return None;
    }
    let error = state.engine.error_state(pr).await.ok().flatten()?;
    let principal_id = state.engine.get_tip(pr).await.ok().flatten()?.principal_id;
    held_statement(state, &principal_id, &error).await
}

/// The attestation `/patch` attaches to a served range, or `None` to serve
/// it unsigned.
///
/// The tip `t` is read AFTER the entries, so it can be newer than what was
/// served; an attestation is only true of the response when the range
/// reaches the attested tip. `served_end` is the last served entry's commit
/// id; with no entries, the range is empty and reaches the tip only when it
/// starts at the attested tip's commit count, i.e. the resync anchor is the
/// attested tip. Positions are compared, not digest strings, so an anchor in
/// any algorithm's spelling counts.
async fn sign_patch_envelope(
    state: &Arc<AppState>,
    t: &TipState,
    pr: &PrincipalGenesis,
    bounded: bool,
    served_end: Option<&str>,
    from: Option<u64>,
) -> Option<coz::CozJson> {
    if bounded {
        tracing::debug!(
            principal = %pr,
            "patch response bounded by `to`; serving unsigned to avoid attesting a later \
             state than what was actually served"
        );
        return None;
    }
    let reaches = match served_end {
        Some(end) => end == t.commit_id,
        None => from == Some(t.commit_count),
    };
    match sign_tip_attestation(state, t).await {
        Ok(Some(coz)) if reaches => Some(coz),
        Ok(Some(_)) => {
            tracing::debug!(
                principal = %pr,
                "patch range does not reach the attested tip; serving unsigned"
            );
            None
        },
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                principal = %pr,
                error = %err,
                "patch envelope signing unavailable; serving unsigned"
            );
            None
        },
    }
}

/// `GET /patch?pg=<PG>&from=<n>&to=<n>` — commit chain delta.
#[tracing::instrument(skip(state))]
pub async fn patch(
    State(state): State<Arc<AppState>>,
    AppQuery(query): AppQuery<PatchQuery>,
) -> Result<impl IntoResponse, AppError> {
    fetch_on_read(&state, &query.pg).await;

    // Retyped from a bare sequence to a content digest (spec author's #140: the
    // anchor root is PR). Parsed here, once, at the same boundary the
    // existing `GET /e/{digest}` handler (`entity`, below) parses a digest
    // path parameter -- a malformed anchor is refused with the app's JSON
    // error envelope, not axum's generic query-rejection, matching that
    // precedent exactly (parse, don't validate).
    let anchor: Option<cyphr::state::TaggedDigest> = match &query.from {
        Some(raw) => Some(
            raw.parse()
                .map_err(|e| AppError::bad_request(format!("invalid resync anchor digest: {e}")))?,
        ),
        None => None,
    };

    let response = state
        .engine
        .get_served_patch(&query.pg, anchor.as_ref(), query.to)
        .await
        .map_err(AppError::engine)?;

    // Fetched unconditionally (not just when entries are empty, as before):
    // the not-found check below still needs it, and the signing step after
    // now needs it too -- one fetch serves both instead of two call sites
    // each deciding independently whether a tip lookup is warranted.
    let tip = state
        .engine
        .get_tip(&query.pg)
        .await
        .map_err(AppError::engine)?;

    if response.entries.is_empty() && tip.is_none() {
        return Err(AppError::not_found(format!(
            "principal {} not found",
            query.pg
        )));
    }

    let from = response.from;
    let served_end = response
        .entries
        .last()
        .map(|entry| entry.commit.commit_id.clone());

    let entries = response
        .entries
        .into_iter()
        .map(|entry| PatchEntryResponse {
            commit_id: entry.commit.commit_id,
            sequence: entry.commit.sequence,
            pr: entry.commit.pr,
            bundle: entry.bundle,
        })
        .collect();
    let in_error = response.fork.is_some();
    let (fork_point, branches) = match response.fork {
        Some(fork) => (
            Some(fork.fork_point),
            Some(
                fork.branches
                    .into_iter()
                    .map(|b| PatchBranchResponse {
                        head: b.head,
                        canonical: b.canonical,
                        entries: b
                            .entries
                            .into_iter()
                            .map(|e| PatchEntryResponse {
                                commit_id: e.commit_id,
                                sequence: e.sequence,
                                pr: e.pr,
                                bundle: e.bundle,
                            })
                            .collect(),
                    })
                    .collect(),
            ),
        ),
        None => (None, None),
    };

    let actions = response
        .actions
        .into_iter()
        .map(PatchActionsResponse::of)
        .collect();

    let payload = PatchResponseBody {
        principal_id: response.principal_id.clone(),
        entries,
        actions,
        fork_point,
        branches,
    };

    // Signed via the same tip-attestation path `/tip` uses (K10): the
    // envelope attests the AUTHORITY's current tip, accurate ONLY when a
    // request is served through to that tip. A bounded `to` can stop short
    // of the tip -- signing the current-tip attestation over a response
    // that does not actually reach it would misdescribe what was served
    // (the bounded-`to` attestation edge). Resolved here by refusing to
    // sign a bounded response rather than attesting a state later than what
    // was actually served -- the simpler of the two resolutions, since
    // re-deriving roots AT an arbitrary bounded position is a materially
    // larger change. `to=None` (every existing caller and test) is
    // unaffected.
    //
    // Unlike `/tip`, a failure to sign is NOT otherwise propagated as a
    // hard error: `/patch`'s entries are independently re-verified by every
    // witness that applies them (`submit_commit`), so an authority whose
    // own re-derived roots momentarily disagree with its index (the same
    // desync guard `/tip` enforces strictly) is safer serving them
    // unsigned than refusing to serve at all.
    //
    // In Error no tip exists to attest (SPEC 15.5): the statement is the
    // held one `/tip` signs, naming the heads, and a bounded `to`
    // (which could stop short of them) is served unsigned as above.
    let coz = match tip {
        Some(_) if in_error => held_patch_statement(&state, &query.pg, query.to.is_some()).await,
        Some(t) => {
            sign_patch_envelope(
                &state,
                &t,
                &query.pg,
                query.to.is_some(),
                served_end.as_deref(),
                from,
            )
            .await
        },
        _ => None,
    };

    match coz {
        Some(coz) => Ok(Json(Envelope::signed(payload, coz))),
        None => Ok(Json(Envelope::unsigned(payload))),
    }
}

/// `POST /push` — accept and validate a signed commit bundle.
///
/// Authorization is the payload's own signatures (ARCHITECT RULING R7):
/// no bearer token is required, including for a brand-new principal's
/// genesis (which cannot have logged in yet). A bearer token is an
/// OPTIONAL admission/anti-abuse knob -- if one IS presented, it must
/// name this same principal.
#[tracing::instrument(
    skip(state, headers, peer, request),
    fields(
        principal_id = %request.principal_id,
        blob_count = request.bundle.cozies().count()
    )
)]
pub async fn push(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: Option<axum::Extension<crate::transport::AuthenticatedPeer>>,
    invite: Option<axum::Extension<crate::admission::InviteToken>>,
    AppJson(request): AppJson<PushRequest>,
) -> Result<impl IntoResponse, AppError> {
    if request.bundle.is_empty() {
        return Err(AppError::bad_request("empty commit bundle"));
    }

    crate::auth::middleware::check_push_admission(
        // A header wins over the body's token (the Noise transport has no
        // headers).
        crate::auth::middleware::bearer_token(&headers).or(request.token.as_deref()),
        state.identity().map(|i| &**i),
        state.config.audience.as_deref(),
        &state.engine,
        &request.principal_id,
        crate::auth::server_now(),
        peer.as_ref().map(|p| p.0.handshake_hash.as_slice()),
    )
    .await?;

    // Key death (SPEC §6.4) is refused by the engine at admission
    // (`EngineError::DeadKey`), for this route and every other that submits.

    // The edge decodes the wire bundle once, and what the engine takes is
    // the decoded kind: a commit, or data actions. A bundle that is neither
    // (a rider, no coz, a key no coz introduces, a stated cad or czd that is
    // not the coz's) is refused here with the engine's own answer to it.
    let refuse = |e: cyphr::replay::BundleWireError| AppError::engine(e.into());
    let bundle = request.bundle.decode().map_err(refuse)?;
    let parent = match &request.parent {
        Some(parent) if parent.is_empty() => {
            return Err(AppError::bad_request("empty parent bundle"));
        },
        Some(parent) => Some(parent.decode_commit().map_err(refuse)?),
        None => None,
    };

    // Genesis auto-detection: the engine resolves genesis from stored
    // state (existing principal) or from the submitted blobs (new principal).
    let result = match (&bundle, &parent) {
        (cyphr::replay::Bundle::Actions(_), Some(_)) => {
            return Err(AppError::bad_request(
                "a pair offers commits: its bundle holds data actions",
            ));
        },
        (cyphr::replay::Bundle::Actions(actions), None) => {
            state
                .engine
                .submit_actions(&request.principal_id, None, actions)
                .await
        },
        // A genesis has no parent; the pair path would admit a principal
        // without spending its invite.
        (cyphr::replay::Bundle::Commit(_), Some(_)) if invite.is_some() => {
            return Err(AppError::bad_request(
                "a genesis admitted by an invite has no parent bundle",
            ));
        },
        (cyphr::replay::Bundle::Commit(commit), Some(parent)) => {
            state
                .engine
                .submit_pair(&request.principal_id, None, parent, commit)
                .await
        },
        // An invite admission accepted travels with the write that creates
        // the principal, which spends it.
        (cyphr::replay::Bundle::Commit(commit), None) => match invite {
            Some(axum::Extension(crate::admission::InviteToken(hash))) => {
                state
                    .engine
                    .submit_invited_commit(&request.principal_id, None, commit, &hash)
                    .await
            },
            None => {
                state
                    .engine
                    .submit_commit(&request.principal_id, None, commit)
                    .await
            },
        },
    }
    .map_err(AppError::engine)?;

    let tip = result.tip.as_ref().ok_or_else(|| {
        AppError::bad_request("bundle formed no commit and the principal has no committed state")
    })?;
    let signer = state.attestor_signer();
    let (envelope, receipt_unavailable) =
        push_response(&result, tip, crate::auth::server_now(), signer.as_deref()).await;
    if let Some(reason) = receipt_unavailable {
        tracing::error!(
            principal = %result.principal_id,
            %reason,
            "commit is durable but its receipt could not be signed; answering unsigned"
        );
    }
    Ok((StatusCode::CREATED, Json(envelope)))
}

/// Build the `201` body from data already in hand after the commit: the
/// tip the engine computed while ingesting. Nothing here re-reads the index
/// or re-derives roots (the ingest replay is the authority; an index that
/// disagrees is a reindex concern, not a push response).
async fn push_response(
    result: &cyphr_storage::engine::IngestResult,
    tip: &cyphr_storage::engine::CommittedTip,
    now: i64,
    signer: Option<&dyn receipt::ReceiptSigner>,
) -> (Envelope<PushResponse>, Option<receipt::ReceiptError>) {
    let payload = PushResponse {
        blob_hashes: result.blob_hashes.iter().map(|h| h.to_string()).collect(),
        commit_id: tip.commit_id.clone(),
        sequence: tip.sequence,
        roots: PushRoots {
            pr: tip.pr.clone(),
            sr: tip.sr.clone(),
            ar: tip.ar.clone(),
            cr: tip.cr.clone(),
        },
    };
    let Some(signer) = signer else {
        return (Envelope::unsigned(payload), None);
    };
    let roots = receipt::Roots {
        pr: tip.pr.clone(),
        sr: tip.sr.clone(),
        ar: tip.ar.clone(),
        cr: tip.cr.clone(),
    };
    // The commit is durable: `submit_commit` synced the record before it
    // returned, so this signature never attests a commit a power cut can
    // erase. A receipt that cannot be signed degrades the envelope to
    // unsigned, it does not turn the answer into an error.
    match receipt::commit_receipt(
        signer,
        now,
        &result.principal_id,
        tip.sequence,
        tip.commit_id.clone(),
        &roots,
    )
    .await
    {
        Ok(coz) => (Envelope::signed(payload, coz), None),
        Err(reason) => (Envelope::unsigned(payload), Some(reason)),
    }
}

/// `POST /revoke` — accept, verify, and record a self-signed naked revoke
/// (SPEC §6.4).
///
/// A naked revoke is an uncommitted, self-signed `key/revoke` coz: the key
/// named by the coz's `tmb` signs its own revoke. The request body is the
/// signed coz PLUS its disclosed public key (`{pay, sig, keys}`), naming no
/// principal. This handler verifies it replay-free against the DISCLOSED key
/// (via [`crate::revoke::interpret`]) -- no principal load, no chain replay,
/// and never reading the index's content -- and records the full self-signing
/// envelope in the durable global death-set as independently re-verifiable
/// evidence. It never touches any principal's chain (a naked revoke mutates no
/// PR). Thereafter the key is refused GLOBALLY, for every capability and every
/// principal that holds it (see [`crate::auth::login`] and [`push`]).
#[tracing::instrument(skip(state, envelope))]
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    AppJson(envelope): AppJson<serde_json::Value>,
) -> Result<impl IntoResponse, AppError> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    let verified = crate::revoke::interpret(&envelope).await?;

    crate::revoke::record_revoke(&state, &verified.revoked_tmb, &verified.envelope).await?;

    let payload = RevokeResponse {
        revoked_tmb: Base64UrlUnpadded::encode_string(verified.revoked_tmb.as_bytes()),
        recorded: true,
    };
    Ok((StatusCode::OK, Json(Envelope::unsigned(payload))))
}

/// `GET /server` — the server's identity/capability discovery endpoint
/// (`docs/specs/server-identity.md`).
///
/// Declares `attestor` if and only if a bootstrapped principal AND a live
/// signing identity are both present, publishing the PG from the former
/// and the CURRENT key material from the latter -- never the on-disk
/// genesis record or key file, so there is exactly one source of truth
/// per fact. Any other combination declares `repository`: no established
/// chain means nothing honest to pin.
#[tracing::instrument(skip(state))]
pub async fn identity(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, AppError> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    let keyed = match state.attestor() {
        Some((principal, identity)) => {
            let tmb = identity
                .alg()
                .compute_thumbprint(identity.pub_key())
                .ok_or_else(|| AppError::internal("signing identity thumbprint unavailable"))?;
            let genesis_key = principal.genesis_key();
            Some(KeyedIdentity {
                pg: principal.pg().clone(),
                alg: identity.alg().name().to_string(),
                pub_key: Base64UrlUnpadded::encode_string(identity.pub_key()),
                tmb: Base64UrlUnpadded::encode_string(tmb.as_bytes()),
                genesis: GenesisKeyInfo {
                    alg: genesis_key.alg().to_owned(),
                    pub_key: Base64UrlUnpadded::encode_string(genesis_key.pub_key()),
                    tmb: Base64UrlUnpadded::encode_string(genesis_key.tmb().as_bytes()),
                    first_seen: genesis_key.first_seen(),
                },
            })
        },
        None => None,
    };
    let now = crate::auth::server_now();
    let statement_pg = keyed.as_ref().map(|k| k.pg.clone());
    let payload = if state.config.mode == crate::config::ServerMode::Witness {
        IdentityResponse::Witness {
            mode: "witness".to_string(),
            now,
            identity: keyed,
        }
    } else {
        match keyed {
            Some(keyed) => IdentityResponse::Attestor(keyed),
            None => IdentityResponse::Repository,
        }
    };

    // A keyed server, in either mode, signs the principal it is: that
    // statement is what a peer pins from. A keyless server's answer stays
    // unsigned, and a statement that cannot be signed degrades to the same.
    let (Some(pg), Some(signer)) = (statement_pg, state.attestor_signer()) else {
        return Ok(Json(Envelope::unsigned(payload)));
    };
    match receipt::server_report(signer.as_ref(), now, &pg).await {
        Ok(coz) => Ok(Json(Envelope::signed(payload, coz))),
        Err(reason) => {
            tracing::warn!(%reason, "/server statement not signed; answering unsigned");
            Ok(Json(Envelope::unsigned(payload)))
        },
    }
}

/// `GET /e/{digest}` — content-addressed entity lookup.
///
/// A digest may name several holders (SPEC 7.6 lets principals that share
/// keys reuse a coz). A czd or blob-hash digest still names one blob: the
/// store keeps a coz's unsigned `key` member only on key-introducing cozes,
/// so every holder shares one canonical blob. A state or auth root digest
/// can differ between holders; the first holder in canonical order is
/// served. SR and AR are root digests, not hashes of the served bytes: a
/// client verifies them by verifying the commit that contains them. The response is not
/// authenticated by the server: clients verify what they fetch. The bytes are signed, so that is
/// always possible.
#[tracing::instrument(skip(state))]
pub async fn entity(
    State(state): State<Arc<AppState>>,
    Path(digest_str): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let digest: cyphr::state::TaggedDigest = digest_str
        .parse()
        .map_err(|e| AppError::bad_request(format!("invalid digest: {e}")))?;

    let data = state
        .engine
        .get_entity(&digest)
        .await
        .map_err(AppError::engine)?;

    match data {
        Some(bytes) => Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )),
        None => Err(AppError::not_found(format!(
            "entity {digest_str} not found"
        ))),
    }
}

// ========================================================================
// #98/#156: the receipt `sequence` must never silently wrap
// ========================================================================

/// White-box coverage for #98/#156: a receipt/response `sequence` is the
/// post-state commit count minus one, which wraps on a zero count. The
/// zero count is unreachable via ordinary commit ingestion (a `TipState`
/// is only recorded after indexing at least one commit), but nothing in
/// the type enforces that, so this drives `sign_tip_attestation` with a
/// hand-constructed [`TipState`] -- no HTTP path can feed it one.
#[cfg(test)]
mod commit_count_underflow_tests {
    use std::sync::Arc;

    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    use tempfile::TempDir;

    use super::*;
    use crate::auth::principal::ServerPrincipal;
    use crate::config::ServerConfig;

    /// A keyed, bootstrapped [`AppState`] -- mirrors
    /// `tests/common/mod.rs::attestor_server()`, duplicated here (rather
    /// than reused) because that helper lives in a separate
    /// integration-test crate and cannot see `sign_tip_attestation`,
    /// which is private to this module.
    async fn attestor_state() -> (Arc<AppState>, TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("signing-key.json");
        let kp = coz::Alg::Ed25519.generate_keypair();
        let file = serde_json::json!({
            "alg": kp.alg.name(),
            "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
            "v": 1,
            "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
        });
        std::fs::write(&key_path, serde_json::to_vec(&file).unwrap()).unwrap();

        let config = ServerConfig {
            data_dir: dir.path().join("data"),
            signing_key_path: Some(key_path.clone()),
            ..Default::default()
        };
        let mut state = crate::open_roomy(config).expect("keyed AppState opens");
        let identity = state.identity().cloned().expect("keyed state has identity");

        // `state.attestor_identity()` (what `sign_tip_attestation` gates
        // on) requires BOTH `identity` and `principal` to be `Some` --
        // bootstrap the server's own principal purely to satisfy that
        // gate. The fixture tip each test below actually signs comes from
        // a SEPARATE, purpose-built genesis push (`push_test_genesis`),
        // not the server's own chain, so it goes through the same
        // blob-only genesis read (`submit_commit` with no `Genesis`) a
        // real client request does.
        let sp = ServerPrincipal::create(&state.engine, identity, &key_path)
            .await
            .expect("bootstrap the server principal");
        state.establish(Arc::new(sp)).expect("keyed");

        (Arc::new(state), dir)
    }

    /// Push a minimal, data-free genesis commit for a fresh principal
    /// through the engine directly -- a genesis key that creates itself and
    /// one further key, then signs the `principal/create` and
    /// `commit/create` (SPEC 5.1), every `key/create` disclosing its key
    /// so `submit_commit` reads the genesis from the blobs alone. Mirrors
    /// `tests/common/mod.rs::build_genesis_push_body`'s wire shape,
    /// duplicated here (with freshly generated keypairs rather than the
    /// shared `test_fixtures` pool) because that helper lives in the
    /// separate integration-test crate this unit-test module cannot depend
    /// on.
    ///
    /// Returns the principal id the genesis derives (its PG, SPEC 5.1), the
    /// only id the engine accepts for this commit.
    async fn push_test_genesis(state: &AppState, now: i64) -> cyphr::PrincipalGenesis {
        push_test_genesis_ingest(state, now).await.0
    }

    /// [`push_test_genesis`], also returning the engine's ingest result.
    async fn push_test_genesis_ingest(
        state: &AppState,
        now: i64,
    ) -> (cyphr::PrincipalGenesis, cyphr_storage::engine::IngestResult) {
        let g = push_test_genesis_full(state, now).await;
        (g.principal_id, g.ingest)
    }

    /// A pushed genesis, with the live principal and the key that can sign
    /// its next commit.
    struct PushedGenesis {
        principal_id: cyphr::PrincipalGenesis,
        ingest: cyphr_storage::engine::IngestResult,
        principal: cyphr::Principal,
        golden_kp: coz::KeyPair,
    }

    async fn push_test_genesis_full(state: &AppState, now: i64) -> PushedGenesis {
        let key_of = |kp: &coz::KeyPair| {
            let tmb = kp
                .alg
                .compute_thumbprint(&kp.pub_bytes)
                .expect("thumbprint");
            let key = cyphr::Key::new(kp.alg.name().to_string(), tmb.clone(), kp.pub_bytes.clone())
                .expect("key binds its tmb");
            (key, tmb)
        };
        let golden_kp = coz::Alg::Ed25519.generate_keypair();
        let (golden_key, golden_tmb) = key_of(&golden_kp);
        let (new_key, _) = key_of(&coz::Alg::Ed25519.generate_keypair());

        let mut principal = cyphr::Principal::implicit(golden_key)
            .await
            .expect("genesis");
        principal
            .commit_genesis(
                &cyphr::signer::SoftwareSigner::new(
                    golden_kp.alg.name(),
                    &golden_kp.prv_bytes,
                    &golden_kp.pub_bytes,
                    &golden_tmb,
                ),
                &[new_key],
                now,
                "cyphr.me",
            )
            .await
            .expect("genesis commits");
        let bundle = test_fixtures::bundle::last_commit_bundle(&principal).expect("bundle");
        let principal_id = test_fixtures::bundle::genesis_id(&bundle).expect("genesis PG");

        let ingest = state
            .engine
            .submit_commit(
                &principal_id,
                None,
                &bundle.decode_commit().expect("a commit"),
            )
            .await
            .expect("genesis push succeeds");
        PushedGenesis {
            principal_id,
            ingest,
            principal,
            golden_kp,
        }
    }

    /// Push a second commit (`key/create` of a fresh key, signed by the
    /// genesis key) onto a [`PushedGenesis`], moving the index tip.
    async fn push_second_commit(state: &AppState, g: PushedGenesis, now: i64) {
        let PushedGenesis {
            principal_id,
            mut principal,
            golden_kp,
            ..
        } = g;
        let new_kp = coz::Alg::Ed25519.generate_keypair();
        let new_tmb = new_kp
            .alg
            .compute_thumbprint(&new_kp.pub_bytes)
            .expect("thumbprint");
        let golden_tmb = golden_kp
            .alg
            .compute_thumbprint(&golden_kp.pub_bytes)
            .expect("thumbprint");
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": golden_kp.alg.name(),
            "id": Base64UrlUnpadded::encode_string(new_tmb.as_bytes()),
            "now": now,
            "tmb": Base64UrlUnpadded::encode_string(golden_tmb.as_bytes()),
            "typ": "cyphr.me/cyphr/key/create",
        }))
        .expect("pay json");
        let (sig, cad) = coz::sign_json(
            &pay,
            golden_kp.alg.name(),
            &golden_kp.prv_bytes,
            &golden_kp.pub_bytes,
        )
        .expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, golden_kp.alg.name()).expect("czd");
        let new_key = cyphr::Key::new(
            new_kp.alg.name().to_string(),
            new_tmb.clone(),
            new_kp.pub_bytes.clone(),
        )
        .expect("key binds its tmb")
        .with_first_seen(now);
        let mut scope = principal.begin_commit();
        scope
            .verify_and_apply(&pay, &sig, czd, Some(new_key))
            .expect("key/create verifies");
        scope
            .finalize_with_software(
                &cyphr::signer::SoftwareSigner::new(
                    golden_kp.alg.name(),
                    &golden_kp.prv_bytes,
                    &golden_kp.pub_bytes,
                    &golden_tmb,
                ),
                now,
                "cyphr.me",
            )
            .await
            .expect("second commit finalizes");
        let bundle = test_fixtures::bundle::last_commit_bundle(&principal).expect("bundle");
        state
            .engine
            .submit_commit(
                &principal_id,
                None,
                &bundle.decode_commit().expect("a commit"),
            )
            .await
            .expect("second push succeeds");
    }

    /// U3 claim: an attestation is of the commit the tip names, whatever
    /// has landed since it was read -- the race `GET /tip` and `GET /patch`
    /// have between reading the index tip and deriving its roots. Roots are
    /// derived at the commit, never from the principal's current chain, so
    /// a stale tip attests itself (sequence 0, its own roots), is not a 500,
    /// and is never answered with a newer commit's roots. Red where the
    /// attestation moves to the newer tip (the retry the budget loop did).
    #[tokio::test]
    async fn a_stale_tip_attests_the_commit_it_names() {
        let (state, _dir) = attestor_state().await;
        let g = push_test_genesis_full(&state, 1_700_300_000).await;
        let principal_id = g.principal_id.clone();
        let t1 = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("tip");
        push_second_commit(&state, g, 1_700_300_100).await;
        let t2 = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("tip");
        assert_ne!(
            t1.commit_id, t2.commit_id,
            "the second commit moved the tip"
        );

        let attested = sign_tip_attestation(&state, &t1)
            .await
            .expect("a stale tip is attested, not a 500")
            .expect("keyed server signs");
        assert_eq!(attested.pay["commit_id"], serde_json::json!(t1.commit_id));
        assert_eq!(attested.pay["sequence"], serde_json::json!(0));
        assert_eq!(attested.pay["roots"]["pr"], serde_json::json!(t1.pr));
        assert_ne!(t1.pr, t2.pr, "the newer commit has other roots");
    }

    /// Claim: `/patch` signs only a range that reaches the attested tip. The
    /// tip is read after the entries, so a commit landing between the two
    /// reads leaves entries ending at the older commit while the tip is
    /// newer. Red when such a response is signed anyway.
    #[tokio::test]
    async fn patch_envelope_unsigned_when_a_commit_lands_after_the_entries() {
        let (state, _dir) = attestor_state().await;
        let g = push_test_genesis_full(&state, 1_700_400_000).await;
        let principal_id = g.principal_id.clone();
        let served = state
            .engine
            .get_patch(&principal_id, None, None)
            .await
            .expect("get_patch");
        let served_end = served.entries.last().map(|e| e.commit.commit_id.clone());
        push_second_commit(&state, g, 1_700_400_100).await;
        let later = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("tip");
        assert_ne!(served_end.as_deref(), Some(later.commit_id.as_str()));

        let coz = sign_patch_envelope(
            &state,
            &later,
            &principal_id,
            false,
            served_end.as_deref(),
            None,
        )
        .await;
        assert!(coz.is_none(), "entries end before the attested tip");

        // Control: a range that does reach the tip is signed.
        let full = state
            .engine
            .get_patch(&principal_id, None, None)
            .await
            .expect("get_patch");
        let end = full.entries.last().map(|e| e.commit.commit_id.clone());
        let coz =
            sign_patch_envelope(&state, &later, &principal_id, false, end.as_deref(), None).await;
        assert!(coz.is_some(), "a range reaching the tip is attested");
    }

    /// Claim: an anchored request with no entries is signed only when the
    /// anchor is the attested tip. Red when it is signed against a tip that
    /// moved past the anchor.
    #[tokio::test]
    async fn patch_envelope_empty_range_signs_only_at_the_anchor() {
        let (state, _dir) = attestor_state().await;
        let g = push_test_genesis_full(&state, 1_700_500_000).await;
        let principal_id = g.principal_id.clone();
        let t1 = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("tip");
        let after_t1 = t1.commit_count;
        push_second_commit(&state, g, 1_700_500_100).await;
        let t2 = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("tip");

        // Nothing served after t1, but the tip is t2: the empty range does
        // not reach it.
        let stale =
            sign_patch_envelope(&state, &t2, &principal_id, false, None, Some(after_t1)).await;
        assert!(stale.is_none(), "anchor t1 is not the attested tip t2");

        // Caught up: the anchor is the attested tip.
        let fresh = sign_patch_envelope(
            &state,
            &t2,
            &principal_id,
            false,
            None,
            Some(t2.commit_count),
        )
        .await;
        assert!(fresh.is_some(), "anchor at the tip is attested");
    }

    /// Claim: the tip `submit_commit` returns is exactly the tip the index
    /// then serves, so a push answer built from it cannot disagree with
    /// `GET /tip`. Red if ingest and the indexer pick different digest
    /// variants, or the sequence is off by one.
    #[tokio::test]
    async fn push_response_tip_equals_the_indexed_tip() {
        let (state, _dir) = attestor_state().await;
        let (principal_id, ingest) = push_test_genesis_ingest(&state, 1_700_200_200).await;
        let committed = ingest.tip.expect("a commit forms a tip");
        let indexed = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("indexed");
        assert_eq!(committed.sequence, indexed.commit_count - 1);
        assert_eq!(committed.commit_id, indexed.commit_id);
        assert_eq!(
            (committed.pr, committed.sr, committed.ar, committed.cr),
            (indexed.pr, indexed.sr, indexed.ar, indexed.cr)
        );
    }

    /// RED: a [`TipState`] reporting `commit_count == 0` -- unreachable
    /// via the real commit-ingestion path today, but nothing in the TYPE
    /// enforces that, which is exactly #98/#156's complaint -- must never
    /// let `sign_tip_attestation` sign a receipt at all, and must never
    /// panic doing so.
    ///
    /// Once the subtraction is checked, this test passes either
    /// because the call returns an explicit error or because it falls
    /// back to unsigned (`Ok(None)`) -- either is an acceptable "typed
    /// absence"; the exact representation is left open, and only signing a
    /// receipt at all is disallowed.
    ///
    /// Driven through `tokio::spawn` (not an in-place `.await`) so a
    /// debug-mode overflow panic is CAUGHT as a `JoinError` rather than
    /// aborting the test process outright -- this must fail loudly under
    /// plain `cargo test` (the debug profile most contributors run), not
    /// only under `--release`, binding both consequences the issues name
    /// (a debug panic and a release-mode `u64::MAX` wrap) under one
    /// property.
    #[tokio::test]
    async fn sign_tip_attestation_zero_commit_count_never_wraps_or_panics() {
        let (state, _dir) = attestor_state().await;
        let principal_id = push_test_genesis(&state, 1_700_200_100).await;

        let real_tip = state
            .engine
            .get_tip(&principal_id)
            .await
            .expect("get_tip")
            .expect("a real tip exists after the genesis push");

        // A hand-corrupted copy of a REAL, otherwise-consistent tip: every
        // root still matches what `attested_roots` re-derives from the
        // chain (so its index-disagreement check does not fail before the
        // subtraction runs), with only `commit_count` forced to the
        // claimed-unreachable value.
        let mut corrupted = real_tip.clone();
        corrupted.commit_count = 0;

        let state_for_task = Arc::clone(&state);
        let outcome =
            tokio::spawn(async move { sign_tip_attestation(&state_for_task, &corrupted).await })
                .await;

        match outcome {
            Err(join_err) => panic!(
                "commit_count == 0 must not panic (a debug-mode u64 underflow trap): {join_err}"
            ),
            Ok(Ok(Some(signed))) => {
                let sequence = signed.pay["sequence"].clone();
                panic!(
                    "commit_count == 0 must never produce a signed receipt at all (a typed \
                     absence is required, not a value) -- got a signed sequence claim: {sequence}"
                );
            },
            Ok(Ok(None)) | Ok(Err(_)) => {
                // Acceptable: refused to sign, one way or the other -- the
                // exact representation is left open.
            },
        }
    }
}

// ========================================================================
// A committed push is always reported as committed
// ========================================================================

/// Claim: once a commit is durable, the push answer is `201` carrying that
/// commit's tip -- a receipt that cannot be signed degrades to an unsigned
/// envelope, never to an error. Red if `push_response` fails (the route
/// would answer 500 for a write that landed).
///
/// Pure-function tests, because no fault reachable over HTTP lands after a
/// durable commit (see `tests/peer_bounds.rs`). The failure is injected
/// through `receipt::commit_receipt`'s own refusal of a value that is not a
/// digest. A failing signer is covered end to end in
/// `tests/receipt_signer.rs`.
#[cfg(test)]
mod push_response_tests {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    use cyphr_storage::engine::{CommittedTip, IngestResult};

    use super::*;
    use crate::envelope::Statement;

    fn digest(fill: u8) -> String {
        format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[fill; 32]))
    }

    fn pg(fill: u8) -> cyphr::PrincipalGenesis {
        digest(fill).parse().expect("labelled id")
    }

    fn identity() -> (crate::auth::ServerIdentity, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let kp = coz::Alg::Ed25519.generate_keypair();
        let path = dir.path().join("key.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "alg": kp.alg.name(),
                "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
                "v": 1,
                "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
            }))
            .unwrap(),
        )
        .unwrap();
        (
            crate::auth::ServerIdentity::load_from_path(&path).expect("load key"),
            dir,
        )
    }

    fn committed(commit_id: String) -> (IngestResult, CommittedTip) {
        let tip = CommittedTip {
            sequence: 4,
            commit_id,
            pr: digest(1),
            sr: Some(digest(2)),
            ar: Some(digest(3)),
            cr: Some(digest(4)),
        };
        let result = IngestResult {
            principal_id: pg(9),
            blob_hashes: Vec::new(),
            manifest_hash: None,
            tip: Some(tip.clone()),
        };
        (result, tip)
    }

    /// The payload and the signed statement of one response
    /// state "no commit root yet" the same way: JSON `null` (#147 retired
    /// the `""` sentinel on the wire). Unit: no ordinary push reaches a tip
    /// with no commit root.
    #[tokio::test]
    async fn absent_cr_is_null_in_payload_and_statement() {
        let (identity, _dir) = identity();
        let (result, mut tip) = committed(digest(5));
        tip.cr = None;
        let (env, unavailable) = push_response(
            &result,
            &tip,
            1_700_000_000,
            Some(&identity as &dyn receipt::ReceiptSigner),
        )
        .await;
        assert!(unavailable.is_none(), "receipt must sign: {unavailable:?}");
        let wire = serde_json::to_value(&env).expect("envelope serializes");
        let payload_cr = &wire["payload"]["roots"]["cr"];
        let signed_cr = &wire["statement"]["coz"]["pay"]["roots"]["cr"];
        assert_eq!(payload_cr, signed_cr, "wire: {wire}");
        assert!(signed_cr.is_null(), "wire: {wire}");
    }

    /// Backs: a receipt-signing failure never turns a committed push into an error; the commit is
    /// reported unsigned. Unit: a non-digest `commit_id` is unreachable through real ingest.
    #[tokio::test]
    async fn push_response_receipt_failure_is_still_a_committed_answer() {
        let (identity, _dir) = identity();
        // Not a digest: `commit_receipt` refuses to sign it.
        let (result, tip) = committed("not-a-digest".to_string());
        let (env, unavailable) = push_response(
            &result,
            &tip,
            1_700_000_000,
            Some(&identity as &dyn receipt::ReceiptSigner),
        )
        .await;
        assert!(matches!(
            unavailable,
            Some(receipt::ReceiptError::Field { .. })
        ));
        assert!(matches!(env.statement, Statement::Unsigned));
        assert_eq!(env.payload.sequence, 4, "the commit is still reported");
        assert_eq!(env.payload.commit_id, "not-a-digest");
    }
}

// ========================================================================
// Operability
// ========================================================================

/// `GET /healthz` -- can this peer serve? Unauthenticated; the body names
/// no principal, path, or error text (causes go to the log, not the wire).
pub async fn healthz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // A failed sync of the record leaves it refusing every write until
    // restart, and the sentinel probe may still succeed (it is not that
    // sync).
    if !state.engine.durability_lost() && state.health.storage_writable().await {
        (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "unavailable",
                "error": "storage unavailable",
            })),
        )
    }
}

/// `GET /metrics` -- Prometheus text exposition of the request, refusal,
/// accepted-push and commit-log-behind counters.
pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render(state.engine.log_append_failures()),
    )
}
