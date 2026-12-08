//! # Cyphr Server
//!
//! Server for the Cyphr Protocol, exposing the MSS API
//! over HTTP.
//!
//! The server is structured as a library + binary crate:
//! - Library (`lib.rs`) owns the application state, route wiring, and the `serve()` entry point.
//! - Binary (`main.rs`) handles CLI parsing and process lifecycle.

// The handlers' `Send` proof walks the whole async call chain down through
// the storage engine (`/tip` -> attestation -> root re-derivation ->
// engine); the default depth of 128 is exceeded and rustc warns that this
// will become a hard error.
#![recursion_limit = "256"]

pub mod admission;
pub mod auth;
pub mod config;
pub mod envelope;
pub mod error;
pub mod gossip;
mod http_serve;
pub mod logging;
pub mod metrics;
pub mod ops;
pub mod rate_limit;
pub mod receipt;
pub mod revoke;
pub mod routes;
pub mod transport;

use std::sync::Arc;

use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::engine::StorageEngine;

// ========================================================================
// Application state
// ========================================================================

/// Shared application state accessible from all route handlers.
///
/// Wrapped in `Arc` and passed via axum's `State` extractor.
///
/// ## Backend note
///
/// The blob store, each principal's Commit Tree, and the index are all
/// durable. The blob store and Commit Trees share one physical `Database`
/// (`FjallBlobStore::from_database` plus `cyphr_blob_fjall::EmlLogs`, per
/// `docs/specs/blob-store-fjall.md`'s `[fjall-single-keyspace]` mandate --
/// which is scoped to blobs+EML, not the index), with each principal's
/// Commit Tree keyed to its own scoped keyspace by `principal_id` and log
/// generation so multiple principals safely share the one database. The index opens
/// its own, separate `Database`: the index is a derived, rebuildable
/// projection of the blob store (root `AGENTS.md` I1), and keeping its
/// storage independent preserves that a blob-store-only failure (lost or
/// corrupted blob content with the index otherwise intact) surfaces as a
/// real, loud lookup failure rather than silently disappearing along with
/// the index that would otherwise share its fate.
pub struct AppState {
    /// Resolved server configuration.
    pub config: config::ServerConfig,

    /// Protocol-aware storage engine.
    pub engine: Arc<
        StorageEngine<FjallBlobStore, FjallIndexer, cyphr_blob_fjall::storage_fjall::FjallStorage>,
    >,

    /// What the server signs with: nothing, a key whose principal is not
    /// yet established, or both ([`Signing`]). Read through
    /// [`AppState::identity`], [`AppState::principal`] and
    /// [`AppState::attestor`]; a principal without its key cannot be
    /// represented.
    signing: auth::Signing,
    /// How long a session lives, validated at construction.
    session_ttl: auth::token::SessionTtl,

    /// Overrides the backend every receipt and tip attestation
    /// signs through; `None` signs with `identity`. A field, not
    /// a copy of `identity`, so a key rotation (which swaps `identity`)
    /// can never leave receipts signing with the retired key. Set with
    /// [`AppState::with_receipt_signer`].
    receipt_signer: Option<Arc<dyn receipt::ReceiptSigner>>,

    /// The permissions a login is granted, supplied by the integrating
    /// service ([`AppState::with_login_policy`]). Defaults to granting none.
    pub login_policy: Arc<dyn auth::policy::LoginPolicy>,

    /// Reusable HTTP client for witness state sync and upstream calls.
    pub http_client: reqwest::Client,

    /// Request, refusal and accepted-push counters behind `GET /metrics`.
    pub metrics: metrics::Metrics,

    /// Storage write probe behind `GET /healthz`.
    pub health: metrics::HealthProbe,
}

/// [`AppState::establish`] was asked for a principal on a server with no
/// signing key.
#[derive(Debug, thiserror::Error)]
#[error("the server holds no signing key, so it has no principal to establish")]
pub struct Keyless;

impl AppState {
    /// Construct application state from resolved configuration.
    ///
    /// If `config.signing_key_path` is set, the signing key must load
    /// successfully or construction fails -- a configured-but-broken key
    /// is a startup error, not a silent fallback to no identity.
    pub fn new(config: config::ServerConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let source = Arc::new(cyphr_storage::engine::FilesystemSpace::new(
            &config.data_dir,
        ));
        Self::new_with_free_space(config, source)
    }

    /// [`Self::new`] reading free space from `source` instead of the
    /// data directory's filesystem.
    pub fn new_with_free_space(
        config: config::ServerConfig,
        source: Arc<dyn cyphr_storage::engine::FreeSpaceSource>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let db = fjall::Database::builder(config.blobs_dir()).open()?;
        let blob_store = FjallBlobStore::from_database(db.clone())?;
        let indexer = FjallIndexer::open(&config.index_dir())?;
        let logs = cyphr_blob_fjall::EmlLogs::new(db)?;
        let engine = Arc::new(
            StorageEngine::with_log_factory(blob_store, indexer, logs)
                .with_free_space_floor(
                    source,
                    cyphr_storage::engine::DEFAULT_MIN_FREE_FRACTION,
                    config.limits.free_space_recheck_writes.get(),
                )
                .with_storage_ceiling(
                    config
                        .limits
                        .max_stored_bytes
                        .map(std::num::NonZeroU64::get),
                )
                .with_data_actions(config.accept_data_actions)
                .with_max_action_bytes(usize::try_from(config.limits.max_action_bytes.get())?)
                .with_embed_budget(usize::try_from(config.limits.max_embed_visits.get())?)
                .with_max_dead_keys(Some(config.limits.max_dead_keys.get())),
        );

        let session_ttl = auth::token::SessionTtl::new(config.session_ttl_secs)?;
        let audience = config.audience.clone().map(auth::Audience::new);
        let signing = match (&config.signing_key_path, audience) {
            (Some(path), audience) => auth::Signing::Keyed {
                identity: Arc::new(auth::ServerIdentity::load_from_path(path)?),
                audience,
                principal: None,
            },
            (None, None) => auth::Signing::Keyless,
            (None, Some(_)) => return Err(config::ConfigError::AudienceWithoutKey.into()),
        };

        let http_client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            // A redirect could carry an upstream call off the peer the
            // operator named (the client's own connector refuses them too).
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let health = metrics::HealthProbe::new(&config.record_dir());

        Ok(Self {
            config,
            engine,
            signing,
            session_ttl,
            receipt_signer: None,
            login_policy: Arc::new(auth::policy::NoPermissions),
            http_client,
            metrics: metrics::Metrics::default(),
            health,
        })
    }

    /// Grant logins the permissions `policy` decides, instead of none.
    #[must_use]
    pub fn with_login_policy(mut self, policy: Arc<dyn auth::policy::LoginPolicy>) -> Self {
        self.login_policy = policy;
        self
    }

    /// Route every receipt and tip attestation through
    /// `signer` instead of the server identity -- the seam a non-exportable
    /// key plugs into. Attestor capability still requires a bootstrapped
    /// principal; the identity stays what bearer tokens sign with.
    ///
    /// The injector owns rotation: [`AppState::rotate_signing_key`]
    /// replaces `identity`, not an injected signer, so after a rotation an
    /// injected signer keeps signing with whatever key it holds. Receipts
    /// it signs with a rotated-out key are refused by clients holding the
    /// post-rotation chain; the injector must swap in a signer for the new
    /// key.
    #[must_use]
    pub fn with_receipt_signer(mut self, signer: Arc<dyn receipt::ReceiptSigner>) -> Self {
        self.receipt_signer = Some(signer);
        self
    }

    /// Rotate the server's signing key.
    ///
    /// Extends the server principal's own chain and rewrites its key file
    /// (via [`auth::principal::ServerPrincipal::rotate`]), then refreshes the
    /// live signing identity so token issuance, login, and push admission —
    /// which read `AppState.identity` — sign and verify with the rotated-in
    /// key rather than the retired one. Requires the principal to have been
    /// bootstrapped (a keyed boot) and a configured key path.
    ///
    /// Taking `&mut self` is deliberate: the swap must be visible to the
    /// identity's consumers, so rotation is only possible where the identity
    /// can actually be updated, never on a shared `Arc<AppState>` behind the
    /// running router.
    pub async fn rotate_signing_key(
        &mut self,
        new_keypair: &coz::KeyPair,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let principal = self
            .principal()
            .cloned()
            .ok_or("server has no principal to rotate (keyless or not yet bootstrapped)")?;
        principal.rotate(&self.engine, new_keypair).await?;

        // Refresh the live signing identity from the rewritten key file, so
        // the token/login/push-admission consumers of `AppState.identity`
        // pick up the new key instead of signing with the retired one.
        let key_path = self
            .config
            .signing_key_path
            .clone()
            .ok_or("server has no signing key path to rewrite")?;
        let fresh = Arc::new(auth::ServerIdentity::load_from_path(&key_path)?);
        if let auth::Signing::Keyed {
            identity,
            principal: Some(_),
            ..
        } = &mut self.signing
        {
            *identity = fresh;
        }
        Ok(())
    }

    /// The server's signing identity, when it is keyed: before its principal
    /// is established as well as after. `None` means the server holds no
    /// signing key; callers that require one must handle that case rather
    /// than assume presence.
    pub fn identity(&self) -> Option<&Arc<auth::ServerIdentity>> {
        self.signing.identity()
    }

    /// What the server signs with and the audience it signs tokens for.
    pub fn signing(&self) -> &auth::Signing {
        &self.signing
    }

    /// How long a session lives.
    pub fn session_ttl(&self) -> auth::token::SessionTtl {
        self.session_ttl
    }

    /// The server's own Cyphr principal, once [`AppState::establish`] has
    /// recorded it: `None` in keyless mode and until [`serve`] has
    /// bootstrapped it (construction via [`AppState::new`] stays
    /// synchronous; the chain is created or found in the async startup
    /// path).
    pub fn principal(&self) -> Option<&Arc<auth::principal::ServerPrincipal>> {
        match &self.signing {
            auth::Signing::Keyed {
                principal: Some(principal),
                ..
            } => Some(principal),
            auth::Signing::Keyless | auth::Signing::Keyed { .. } => None,
        }
    }

    /// Record the server's established `principal`, which makes a keyed
    /// server an attestor.
    ///
    /// # Errors
    ///
    /// [`Keyless`] when the server holds no signing key: a principal needs
    /// the key it signs with.
    pub fn establish(
        &mut self,
        principal: Arc<auth::principal::ServerPrincipal>,
    ) -> Result<(), Keyless> {
        match &mut self.signing {
            auth::Signing::Keyless => Err(Keyless),
            auth::Signing::Keyed {
                principal: slot, ..
            } => {
                *slot = Some(principal);
                Ok(())
            },
        }
    }

    /// This server's attestor capability -- the principal and signing
    /// identity together, present exactly when the principal is
    /// established. The single implementation of that spec-level rule:
    /// every call site that decides whether to sign a response goes through
    /// this or [`AppState::attestor_identity`].
    pub fn attestor(
        &self,
    ) -> Option<(
        &Arc<auth::principal::ServerPrincipal>,
        &Arc<auth::ServerIdentity>,
    )> {
        match &self.signing {
            auth::Signing::Keyed {
                identity,
                principal: Some(principal),
                ..
            } => Some((principal, identity)),
            auth::Signing::Keyless | auth::Signing::Keyed { .. } => None,
        }
    }

    /// The signing identity alone, for attestor-only callers that don't
    /// need the principal itself. Delegates to [`AppState::attestor`] so
    /// there remains exactly one place implementing the check.
    pub fn attestor_identity(&self) -> Option<&Arc<auth::ServerIdentity>> {
        self.attestor().map(|(_, identity)| identity)
    }

    /// The backend attestations sign through, present exactly when
    /// [`AppState::attestor`] is: the injected signer if one was set, else
    /// the live identity. Every server signature other than bearer tokens
    /// goes through this one accessor.
    pub fn attestor_signer(&self) -> Option<Arc<dyn receipt::ReceiptSigner>> {
        let (_, identity) = self.attestor()?;
        Some(
            self.receipt_signer
                .clone()
                .unwrap_or_else(|| identity.clone()),
        )
    }
}

// ========================================================================
// Server lifecycle
// ========================================================================

async fn witness_write_refusal_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, error::AppError> {
    match *req.method() {
        axum::http::Method::POST
        | axum::http::Method::PUT
        | axum::http::Method::DELETE
        | axum::http::Method::PATCH => Err(error::AppError::forbidden(
            "write operations disabled in witness mode",
        )),
        _ => Ok(next.run(req).await),
    }
}

/// Build the application router with all routes and middleware.
///
/// Separated from [`serve`] to enable integration testing without
/// binding a TCP listener.
pub fn build_router(state: Arc<AppState>) -> axum::Router {
    let mut router = axum::Router::new()
        .route("/tip", axum::routing::get(routes::tip))
        .route("/patch", axum::routing::get(routes::patch))
        .route("/branches", axum::routing::get(routes::branches))
        .route("/proof", axum::routing::get(routes::proof))
        .route("/evidence", axum::routing::get(routes::evidence))
        .route("/push", axum::routing::post(routes::push))
        .route("/revoke", axum::routing::post(routes::revoke))
        .route("/revoked", axum::routing::get(routes::revoked))
        .route(
            "/resync",
            axum::routing::post(routes::resync).get(routes::resyncs),
        )
        .route("/e/{digest}", axum::routing::get(routes::entity))
        .route("/server", axum::routing::get(routes::identity))
        .route("/healthz", axum::routing::get(routes::healthz))
        .route("/metrics", axum::routing::get(routes::metrics))
        .route(
            "/auth/challenge",
            axum::routing::post(auth::login::challenge),
        )
        .route("/auth/login", axum::routing::post(auth::login::login))
        .route("/auth/session", axum::routing::post(auth::login::session))
        .fallback(async || error::AppError::not_found("route not found"));

    if state.config.mode == config::ServerMode::Witness {
        router = router.layer(axum::middleware::from_fn(witness_write_refusal_middleware));
    }

    router.with_state(state).layer(
        tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<_>| {
                let request_id = uuid::Uuid::new_v4().to_string();
                tracing::info_span!(
                    "request",
                    method = %request.method(),
                    uri = %request.uri(),
                    request_id = %request_id,
                )
            },
        ),
    )
}

/// The engine's record of spent invites, as admission reads and writes it.
struct EngineInvites(Arc<AppState>);

impl admission::InviteLedger for EngineInvites {
    fn is_spent(
        &self,
        hash: [u8; 32],
    ) -> futures::future::BoxFuture<'_, Result<bool, admission::LedgerError>> {
        Box::pin(async move { Ok(self.0.engine.is_invite_spent(&hash).await?) })
    }
}

/// Build the full application router with all routes, admission layer, rate-limiting layer, and
/// body limit layer.
pub fn build_app_router(state: Arc<AppState>) -> Result<axum::Router, Box<dyn std::error::Error>> {
    let metrics_state = state.clone();
    let admission_config = state.config.admission.clone();
    let probe_state = state.clone();
    let ledger = Arc::new(EngineInvites(state.clone()));
    let resident: admission::ResidentProbe = Arc::new(move |id: cyphr::PrincipalGenesis| {
        let state = probe_state.clone();
        Box::pin(async move {
            state
                .engine
                .get_tip(&id)
                .await
                .map(|tip| tip.is_some())
                .unwrap_or(false)
        })
    });

    let limits = state.config.limits.clone();
    let count_state = state.clone();
    let count_probe: rate_limit::CountProbe = Arc::new(move |id: cyphr::PrincipalGenesis| {
        let state = count_state.clone();
        Box::pin(async move {
            // Actions are kept under the canonical id, so every spelling of
            // the principal must read the one count.
            let id = state.engine.canonical_principal_id(&id).await?;
            let commits = state
                .engine
                .get_tip(&id)
                .await?
                .map_or(0, |tip| tip.commit_count);
            let actions =
                cyphr_storage::index::Indexer::action_count(state.engine.indexer(), &id).await?;
            Ok(commits.saturating_add(actions))
        })
    });

    let mut app = build_router(state);
    if let Some(gate) = admission::layer(
        &admission_config,
        resident,
        ledger,
        limits.max_body_bytes.get() as usize,
    )? {
        app = app.layer(gate);
    }
    app = app.layer(rate_limit::layer(&limits, count_probe));
    app = app.layer(axum::extract::DefaultBodyLimit::max(
        limits.max_body_bytes.get() as usize,
    ));
    // Outermost, so refusals from the admission, rate-limit and body-limit
    // layers are counted too.
    app = app.layer(axum::middleware::from_fn_with_state(
        metrics_state,
        metrics::count,
    ));

    Ok(app)
}

/// Finish or abandon a rotation interrupted by a crash, before the key
/// file is loaded. A no-op (the engine is not even opened) when no
/// `.next` exists, which is every boot but the one after a crash.
pub async fn reconcile_key_rotation(
    config: &config::ServerConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(path) = config.signing_key_path.clone() else {
        return Ok(());
    };
    if !auth::next_key_path(&path).exists() {
        return Ok(());
    }
    // `state` holds the store open; it is dropped on return so `serve`
    // (or the rotation) can take the data directory afterwards.
    let state = AppState::new(config.clone())?;
    let outcome =
        auth::principal::ServerPrincipal::reconcile_key_file(&state.engine, &path).await?;
    match outcome {
        auth::principal::KeyReconciliation::Adopted => {
            tracing::warn!(path = %path.display(), "completed an interrupted key rotation");
        },
        auth::principal::KeyReconciliation::Discarded => {
            tracing::warn!(
                path = %path.display(),
                "discarded a staged key the chain does not know (interrupted rotation)"
            );
        },
        auth::principal::KeyReconciliation::Clean => {},
    }
    Ok(())
}

/// Start the HTTP server with graceful shutdown.
///
/// Binds to `config.listen`, wires routes, and blocks until
/// SIGTERM/SIGINT.
pub async fn serve(config: config::ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    // Install the shutdown signal handler(s) before anything else.
    // `tokio::signal::unix::signal` registers with the OS synchronously, the
    // instant this call runs -- unlike constructing it lazily inside the
    // future `with_graceful_shutdown` is later handed (this crate's first
    // attempt), which does not run until axum first polls that future,
    // itself nested behind the listener bind and router setup below. That
    // gap is a real window in which an early SIGTERM/SIGINT falls through
    // to the OS default disposition (immediate termination) instead of the
    // graceful path -- reproduced under a fully-loaded `cargo test
    // --workspace` run, where scheduler contention widens it enough to
    // lose the race in practice, not just in principle.
    #[cfg(unix)]
    let signals = UnixShutdownSignals::install()?;

    // Finish or abandon an interrupted `rotate-key` before the key file is
    // loaded, so the boot signs with the chain's active key.
    reconcile_key_rotation(&config).await?;

    for warning in config.startup_warnings() {
        tracing::warn!("{warning}");
    }

    let listen_addr = config.listen.clone();
    let transport_listen = config.transport_listen.clone();
    let mut state = AppState::new(config)?;

    // Heal any crash-window manifests the index missed before serving
    state.engine.rebuild_index_from_manifests().await?;

    // On a keyed boot, load the server's own principal (the one holding the
    // key) so its chain is served like any other principal. It is created
    // only by `cyphr-server init`; a store where no principal holds the key
    // refuses to boot. The key path is retained so a later rotation can
    // rewrite the key file; an identity is present exactly when a signing
    // key path is configured.
    if let (Some(identity), Some(key_path)) = (
        state.identity().cloned(),
        state.config.signing_key_path.clone(),
    ) {
        let principal =
            auth::principal::ServerPrincipal::load(&state.engine, &identity, &key_path).await?;
        tracing::info!(pg = %principal.pg(), "server principal established");
        state.establish(Arc::new(principal))?;
    }

    let state = Arc::new(state);
    let app = build_app_router(state.clone())?;
    let gossip = gossip::spawn(&state);

    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    let local_addr = listener.local_addr()?;

    // Report the resolved bind address on stdout (all logs go to stderr) so a
    // caller that requests an ephemeral port with `:0` learns the real port
    // the OS assigned, without ever choosing a port itself. Flush explicitly:
    // piped stdout is block-buffered, and a reader blocks until this lands.
    println!("listening on {local_addr}");
    std::io::Write::flush(&mut std::io::stdout())?;
    tracing::info!(listen = %local_addr, "server started");

    // The Noise transport is an additional carrier for the same router,
    // opt-in by `transport_listen`. A keyless server cannot authenticate
    // itself as a principal, so it refuses the listener (typed) and keeps
    // serving HTTP.
    let transport = match &transport_listen {
        None => None,
        Some(addr) => match transport::spawn_noise(addr, state.clone(), app.clone()).await {
            Ok((local, handle)) => {
                println!("transport listening on {local}");
                std::io::Write::flush(&mut std::io::stdout())?;
                tracing::info!(listen = %local, "transport started");
                Some(handle)
            },
            Err(err) => {
                tracing::error!(%err, "transport listener not started; serving HTTP only");
                None
            },
        },
    };

    // Serve with per-connection peer info so the per-IP fence can key on the
    // real peer address the kernel reports.
    http_serve::serve(
        listener,
        app,
        http_serve::Timeouts {
            header_read: std::time::Duration::from_secs(
                state.config.limits.header_read_timeout_secs.get(),
            ),
            request: std::time::Duration::from_secs(state.config.limits.request_timeout_secs.get()),
            idle: std::time::Duration::from_secs(state.config.limits.idle_timeout_secs.get()),
            max_connections: state.config.limits.max_connections(),
        },
        shutdown_signal(
            #[cfg(unix)]
            signals,
        ),
    )
    .await?;

    if let Some(handle) = transport {
        handle.abort();
    }
    if let Some(handle) = gossip {
        handle.abort();
    }
    tracing::info!("server stopped");
    Ok(())
}

/// Both shutdown signal handlers, registered with the OS the instant
/// [`install`](Self::install) runs -- see the note in [`serve`] on why that
/// timing, not the handle itself, is what this type exists to fix. Held as
/// two separate [`Signal`](tokio::signal::unix::Signal)s rather than
/// interleaved into one stream: each kind installs its own OS handler, and
/// nothing here needs to distinguish which one fired beyond selecting on
/// both.
///
/// **What this closes, and what it does not.** `tokio::signal::unix::signal`
/// registers synchronously with the OS, so calling it as the first
/// statement of [`serve`] completes registration before anything else in
/// the process runs -- the registration-timing race described above is
/// closed, not narrowed; this has been checked against the runtime's own
/// source, not just observed to stop reproducing. A separate, unexplained
/// failure mode remains under sustained CPU load: the process can
/// acknowledge the terminating signal at the OS level and still fail to
/// complete shutdown within a test's time budget, reproduced at roughly 4
/// in 100 runs under heavy oversubscription (once requiring a kill to
/// clear). No mechanism is claimed for that residual -- not the scheduler,
/// not the async runtime, not this crate's own shutdown path -- pending
/// investigation. Tracked as issue #190.
#[cfg(unix)]
struct UnixShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl UnixShutdownSignals {
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }
}

/// Wait for a shutdown signal (Ctrl-C / SIGTERM).
///
/// `axum::serve(..).with_graceful_shutdown(..)` requires a
/// `Future<Output = ()>`, so there is no `Result` to propagate here even in
/// principle -- `install()` is where a failure to register a handler
/// surfaces, deliberately before this future is ever built.
///
/// SIGTERM is handled alongside SIGINT (#172) because it is what every
/// managed process supervisor sends on a routine stop or restart --
/// systemd, Docker, and Kubernetes all default to SIGTERM before
/// escalating to SIGKILL. Left unhandled, its OS default disposition
/// terminates the process immediately: no drain, no "server stopped" log
/// line, and a reboot that looks like a crash rather than a restart.
#[cfg(unix)]
async fn shutdown_signal(mut signals: UnixShutdownSignals) {
    tokio::select! {
        _ = signals.interrupt.recv() => {},
        _ = signals.terminate.recv() => {},
    }
    tracing::info!("shutdown signal received, draining connections");
}

/// Non-Unix targets have no SIGTERM/SIGINT distinction at the OS level;
/// `ctrl_c()` is the portable signal tokio exposes there.
#[cfg(not(unix))]
async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        // Returning would start a graceful shutdown nobody asked for; with
        // no way to observe Ctrl-C the server keeps running until killed.
        tracing::error!(%err, "cannot listen for ctrl_c; graceful shutdown unavailable");
        std::future::pending::<()>().await;
    }
    tracing::info!("shutdown signal received, draining connections");
}

/// [`AppState::new`] over a roomy fake disk: the one way a unit test builds
/// an `AppState`.
#[cfg(test)]
pub(crate) fn open_roomy(
    config: config::ServerConfig,
) -> Result<AppState, Box<dyn std::error::Error>> {
    AppState::new_with_free_space(config, Arc::new(cyphr_storage::engine::FixedSpace::roomy()))
}

#[cfg(test)]
mod tests {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    use super::*;

    fn write_signing_key_file(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("signing-key.json");
        let kp = coz::Alg::Ed25519.generate_keypair();
        let file = serde_json::json!({
            "alg": kp.alg.name(),
            "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
            "v": 1,
            "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
        });
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        path
    }

    /// Backs: a configured but unreadable signing key aborts startup instead of silently serving
    /// keyless. Unit: startup-only path.
    #[test]
    fn app_state_with_broken_signing_key_path_fails_clearly() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let config = config::ServerConfig {
            data_dir: temp_dir.path().join("data"),
            signing_key_path: Some(std::path::PathBuf::from("/nonexistent/signing-key.json")),
            ..Default::default()
        };

        let result = open_roomy(config);
        assert!(
            result.is_err(),
            "a configured-but-missing signing key must fail construction, not panic or silently \
             disable the identity"
        );
    }

    /// Backs: attestor tier needs both identity and a bootstrapped principal.
    /// Unit: each state a server can be in answers the attestor accessors as
    /// that state says; the impossible fourth (a principal with no key) has
    /// no value to test.
    #[tokio::test]
    async fn attestor_reflects_each_signing_state() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let key_path = write_signing_key_file(temp_dir.path());

        // Keyless.
        let keyless = open_roomy(config::ServerConfig {
            data_dir: temp_dir.path().join("keyless"),
            ..Default::default()
        })
        .expect("keyless AppState::new");
        assert!(keyless.identity().is_none());
        assert!(keyless.attestor().is_none());
        assert!(keyless.attestor_identity().is_none());

        // Keyed, not yet bootstrapped.
        let mut state = open_roomy(config::ServerConfig {
            data_dir: temp_dir.path().join("data"),
            signing_key_path: Some(key_path.clone()),
            ..Default::default()
        })
        .expect("AppState::new with a valid key");
        state
            .engine
            .rebuild_index_from_manifests()
            .await
            .expect("rebuild index");
        let identity = state.identity().cloned().expect("a keyed server");
        assert!(state.principal().is_none());
        assert!(state.attestor().is_none());
        assert!(state.attestor_identity().is_none());

        // Attestor.
        let principal = Arc::new(
            auth::principal::ServerPrincipal::create(&state.engine, identity.clone(), &key_path)
                .await
                .expect("bootstrap succeeds"),
        );
        state.establish(principal.clone()).expect("keyed");
        let (p, i) = state.attestor().expect("established -> attestor");
        assert!(Arc::ptr_eq(p, &principal));
        assert!(Arc::ptr_eq(i, &identity));

        // A principal cannot be established without a key.
        let mut keyless = keyless;
        assert!(keyless.establish(principal).is_err());
    }
}
