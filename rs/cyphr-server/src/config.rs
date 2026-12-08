//! 12-factor configuration for cyphr-server.
//!
//! Precedence (highest to lowest):
//! 1. CLI flags
//! 2. Environment variables (`CYPHR_*`)
//! 3. TOML config file
//! 4. Compiled defaults

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Deserialize;

// ========================================================================
// CLI (clap)
// ========================================================================

/// The configuration file read, when present, if `--config` names none.
const DEFAULT_CONFIG_FILE: &str = "cyphr-server.toml";

/// Cyphr Protocol server.
#[derive(Parser, Debug)]
#[command(name = "cyphr-server", version, about)]
pub struct Cli {
    /// Path to a TOML configuration file. Named, it must exist; left out,
    /// `./cyphr-server.toml` is read when present and defaults apply when
    /// not.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Server subcommands (Factor XII — admin processes as one-off commands).
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the HTTP server.
    Serve(ServeArgs),

    /// Rebuild the index from the blob store.
    RebuildIndex {
        /// Data directory containing blob storage.
        #[arg(long, env = "CYPHR_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },

    /// Copy the stopped server's `record/` tree to a new directory. The
    /// signing key is never copied.
    Backup {
        /// Directory to create (must not exist).
        dest: PathBuf,
        #[command(flatten)]
        ops: OpsArgs,
    },

    /// Replace the stopped server's `record/` with a backup and report the
    /// window of commits the restored store lost. The principals re-push
    /// to fill it.
    Restore {
        /// A directory `backup` wrote.
        from: PathBuf,
        #[command(flatten)]
        ops: OpsArgs,
    },

    /// Replay every stored chain from the blob store; exits non-zero and
    /// names each chain that fails. It rebuilds the index and rewrites the
    /// quarantine set from the replay (both derived, never the record).
    VerifyAll {
        #[command(flatten)]
        ops: OpsArgs,
    },

    /// Create the server's own principal from its signing key, once
    /// (offline: the server must be stopped). `serve` never creates it;
    /// it refuses to start on a store where no principal holds the key.
    Init(ServerKeyArgs),

    /// Rotate the server's signing key (offline: the server must be
    /// stopped).
    RotateKey(ServerKeyArgs),

    /// Manage invite tokens (admission policy `invite`).
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },

    /// Manage the server's signing key file.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },

    /// Remove the pin of a gossip peer (offline: the server must be
    /// stopped). A peer is pinned on first use; one that answers as another
    /// principal is refused until its pin is removed here, after which the
    /// next gossip round pins it anew.
    Unpin {
        /// The peer's URL, exactly as configured.
        url: String,

        /// Data directory of the stopped server.
        #[arg(long, env = "CYPHR_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
}

/// `key` subcommands.
#[derive(Subcommand, Debug)]
pub enum KeyAction {
    /// Write a fresh Ed25519 signing key file, owner-only, that `serve
    /// --signing-key-path` accepts. Refuses to overwrite a file.
    Generate {
        /// Where to write the key file.
        #[arg(long)]
        out: PathBuf,
    },
}

/// Arguments shared by the offline operator commands (`backup`, `restore`,
/// `verify-all`).
#[derive(Debug, clap::Args)]
pub struct OpsArgs {
    /// Data directory of the stopped server.
    #[arg(long, env = "CYPHR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// The server's signing key file; only consulted so `backup` and
    /// `restore` can refuse a key inside the tree they copy.
    #[arg(long, env = "CYPHR_SIGNING_KEY_PATH")]
    pub signing_key_path: Option<PathBuf>,
}

/// Arguments for the `init` and `rotate-key` subcommands.
///
/// Overrides layer over the TOML file like [`ServeArgs`], so the command
/// reads the same data directory and key file `serve` does.
#[derive(Debug, clap::Args)]
pub struct ServerKeyArgs {
    /// Data directory holding the server's chain.
    #[arg(long, env = "CYPHR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Path to the server's signing key file (`rotate-key` replaces it in
    /// place).
    #[arg(long, env = "CYPHR_SIGNING_KEY_PATH")]
    pub signing_key_path: Option<PathBuf>,
}

/// `invite` subcommands.
#[derive(Subcommand, Debug)]
pub enum InviteAction {
    /// Issue fresh single-use tokens: append their `sha256` hashes to the
    /// configured tokens file and print the plaintext tokens to distribute.
    New {
        /// Number of tokens to issue.
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
}

/// Arguments for the `serve` subcommand.
///
/// All fields are `Option` so clap only overrides when the user or
/// environment provides a value. The merge logic in [`resolve_config`]
/// layers these over the TOML file and compiled defaults.
#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// Listen address (e.g., 127.0.0.1:3000).
    #[arg(long, env = "CYPHR_LISTEN")]
    pub listen: Option<String>,

    /// Listen address for the Noise transport (e.g., 127.0.0.1:3100). When
    /// unset the transport is off. A keyless server refuses it.
    #[arg(long, env = "CYPHR_TRANSPORT_LISTEN")]
    pub transport_listen: Option<String>,

    /// Data directory for blob and index storage.
    #[arg(long, env = "CYPHR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Log output format.
    #[arg(long, env = "CYPHR_LOG_FORMAT")]
    pub log_format: Option<LogFormat>,

    /// Server operating mode.
    #[arg(long, env = "CYPHR_MODE")]
    pub mode: Option<ServerMode>,

    /// Path to the server's signing key file (see `auth::ServerIdentity`).
    /// When unset, the server holds no signing identity.
    #[arg(long, env = "CYPHR_SIGNING_KEY_PATH")]
    pub signing_key_path: Option<PathBuf>,

    /// The audience identity clients must name when logging in (the
    /// authority segment of the login `typ`, e.g. a domain like
    /// `cyphr.me`). When unset, the server accepts no logins. See
    /// `auth::login`.
    #[arg(long, env = "CYPHR_AUDIENCE")]
    pub audience: Option<String>,

    /// Lifetime of a login session's bearer token, in seconds (at most
    /// [`MAX_SESSION_TTL_SECS`]; out of range is refused at startup). A session is never extended;
    /// a client that wants a longer one signs in again.
    #[arg(long, env = "CYPHR_SESSION_TTL_SECS")]
    pub session_ttl_secs: Option<i64>,

    /// A peer to gossip with (repeatable, or comma-separated): its base
    /// URL, dialled exactly as given. Replaces the `[gossip] peers` list.
    #[arg(
        long = "gossip-peer",
        env = "CYPHR_GOSSIP_PEERS",
        value_delimiter = ','
    )]
    pub gossip_peers: Vec<String>,

    /// Seconds between gossip rounds (`[gossip] interval_secs`).
    #[arg(long, env = "CYPHR_GOSSIP_INTERVAL_SECS")]
    pub gossip_interval_secs: Option<u64>,

    /// Fetch a principal from the peers when a read asks for one this
    /// server does not hold (`[gossip] fetch_on_read`). Unset, the mode
    /// decides: on for `witness`, off for `service`.
    #[arg(long, env = "CYPHR_GOSSIP_FETCH_ON_READ")]
    pub gossip_fetch_on_read: Option<bool>,

    /// Allow plain `http://` to a non-loopback upstream (the witness
    /// authority and gossip peers). Off by default: every byte would cross
    /// the network readable and forgeable.
    #[arg(long, env = "CYPHR_ALLOW_CLEARTEXT_UPSTREAM")]
    pub allow_cleartext_upstream: bool,
}

// ========================================================================
// Resolved configuration
// ========================================================================

/// Fully-resolved server configuration.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Listen address.
    pub listen: String,

    /// Listen address for the principal-authenticated Noise transport
    /// (`crate::transport`). `None` keeps the transport off.
    #[serde(default)]
    pub transport_listen: Option<String>,

    /// Data directory.
    pub data_dir: PathBuf,

    /// Log format.
    pub log_format: LogFormat,

    /// Operating mode.
    pub mode: ServerMode,

    /// Path to the server's signing key file. `None` means the server
    /// holds no signing identity (see `auth::ServerIdentity`).
    #[serde(default)]
    pub signing_key_path: Option<PathBuf>,

    /// The audience identity clients must name in a login payload's
    /// `typ` authority segment, verified against this value (see
    /// `auth::login`). `None` means logins are not accepted.
    #[serde(default)]
    pub audience: Option<String>,

    /// Lifetime of a login session's bearer token, in seconds, in
    /// `1..=`[`MAX_SESSION_TTL_SECS`]. Short because a bearer token is
    /// good for whoever holds it until it expires (see `auth::token`).
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: i64,

    /// Whether upstream calls (the gossip peers) may
    /// use plain `http://` to a host that is not loopback. Off by default:
    /// a tip report or a patch could be rewritten in transit. `https://`
    /// and loopback never need it.
    #[serde(default)]
    pub allow_cleartext_upstream: bool,

    /// Peer-side anti-entropy (the `[gossip]` TOML table).
    #[serde(default)]
    pub gossip: GossipConfig,

    /// Whether the server accepts data actions (SPEC 16: optional and
    /// application-specific). Off, it takes only the chain and refuses a
    /// bundle carrying an action with a named error. On by default.
    #[serde(default = "default_accept_data_actions")]
    pub accept_data_actions: bool,

    /// Server-side admission policy (the `[admission]` TOML table). Gates
    /// new-principal residency only; defaults to `Open` (permissionless).
    #[serde(default)]
    pub admission: AdmissionConfig,

    /// Server-side resource fences (the `[limits]` TOML table). Bounds
    /// per-request resource use -- rate, body size, per-principal commit
    /// count -- orthogonally to the protocol. Every field has a conservative,
    /// overridable default, so a bare server (no `[limits]` table) is still
    /// bounded rather than unlimited.
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// Peer-side anti-entropy (the `[gossip]` TOML table): a timer that runs
/// the verifier's pull step (`cyphr_net::pull`) against configured
/// peers for every principal this server holds, and stores what verifies.
///
/// Peers are mirrors of principal-signed objects, so the list is this
/// operator's choice of whom to ask, not a trust list. It is dialled at the
/// address given, so a deployment (or the scenario proxy) can carry and cut
/// that link.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GossipConfig {
    /// The peers to pull from, each a base URL dialled exactly as given.
    /// A peer is pinned on first use: it answers `/server` as the principal
    /// it is, and that is recorded. Empty (the default) keeps gossip off.
    pub peers: Vec<String>,

    /// Whether a read of a principal this server does not hold fetches it
    /// from the peers. Unset, the mode decides ([`ServerConfig::fetches_on_read`]).
    pub fetch_on_read: Option<bool>,

    /// Seconds between rounds. A round resumes each held principal from the
    /// engine's kept state and skips one every peer reports idle, so a round
    /// costs the commits that are new; every round still makes a request
    /// per peer, so the default is minutes of slack, not seconds, and a
    /// deployment that wants faster convergence pays for it here.
    pub interval_secs: u64,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            fetch_on_read: None,
            interval_secs: 60,
        }
    }
}

/// Resource-fence limits (the `[limits]` TOML table). Additive to
/// `[admission]` and mirroring its structured-config pattern; consumed only by
/// the `rate_limit` fences composed in [`crate::serve`], never by a protocol
/// handler.
///
/// `#[serde(default)]` makes every field independently omittable, so a partial
/// `[limits]` table tunes one fence and inherits defaults for the rest. The
/// three caps are `NonZeroU64`: a zero would silently refuse every body,
/// every principal's first commit or every naked revoke, so it does not
/// deserialize.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Maximum request body in bytes; an over-cap body is refused `413` before
    /// any handler work. Defaults to 2 MiB (the historical push-body bound).
    pub max_body_bytes: NonZeroU64,

    /// Per-principal hard cap on commits and action bundles held (a bundle counts one, however
    /// many actions it holds). A principal already at or over this many is refused a further write
    /// with a distinct quota `4xx`. Generous by default so it bounds runaway growth without
    /// impeding ordinary use.
    pub count_quota: NonZeroU64,

    /// Rate bucket keyed on the connection peer address (per-IP fence).
    ///
    /// There is deliberately no per-principal RATE bucket: keying a rate
    /// fence on the `principal_id` peeked from a raw, unverified `/push`
    /// body would let an unauthenticated attacker throttle a victim merely
    /// by naming its principal in a garbage flood (the peeked field is never
    /// authenticated before the fence would see it). The write path is
    /// bounded instead by this per-IP fence (keyed on the real, un-nameable
    /// TCP peer) and `count_quota` below (which reads durable, uninflatable
    /// commit-count state, so garbage pushes -- which never commit -- cannot
    /// inflate it).
    pub per_ip: RateBucket,

    /// Per-operation bucket for reads (`GET` routes) -- generous.
    pub read: RateBucket,

    /// Per-operation bucket for `POST /push` -- the tightest, as the write
    /// path is the costliest operation.
    pub push: RateBucket,

    /// Per-operation bucket for the login / challenge routes.
    pub login: RateBucket,

    /// Per-operation bucket for `POST /revoke`. Ordinary limits -- `/revoke`
    /// is not exempt from rate limiting.
    pub revoke: RateBucket,

    /// The most keys the naked-revoke death set may hold. A naked revoke
    /// needs no prior knowledge of its key, so this quota (with the rate
    /// buckets) is what bounds the set; a revoke past it is refused `507`.
    pub max_dead_keys: NonZeroU64,

    /// The most bytes one stored data action may take (its wire blob); a
    /// push carrying a larger one is refused whole. Defaults to 64 KiB.
    pub max_action_bytes: NonZeroU64,

    /// The visits one resolution of an embedded principal may spend, at an
    /// admission and in a gossip round (SPEC 10: services may limit depth).
    /// A member past it is unresolved, which a push is answered as a retry
    /// (`503`), never as an unknown key. Defaults to 256.
    pub max_embed_visits: NonZeroU64,

    /// The most embedded principals one gossip round locates and pulls, the
    /// peers' answer to where each is. Defaults to 16.
    pub max_embed_located: NonZeroU64,

    /// The most bytes the blob store may hold, as the engine counts them.
    /// A write that would pass it is refused `507` and nothing of it is
    /// stored; reads, and the revoke of a held key, still work. Unset by
    /// default, and then a write is refused once the store would leave less
    /// than 10% of the data directory's filesystem free (free space is
    /// re-read every `free_space_recheck_writes` writes, 64 by default, so
    /// the store can overshoot that line by the blobs admitted in between,
    /// up to 128 MiB at the default, plus the index and log growth beside
    /// them). Set, this figure replaces that floor: size it to the
    /// disk the data directory sits on, leaving room for the index
    /// (rebuildable) and the server's other stores. Storage pressure is
    /// relieved by refusing writes, never by pruning history.
    #[serde(default)]
    pub max_stored_bytes: Option<NonZeroU64>,

    /// Writes between two reads of the data directory's free space, for
    /// the floor that applies while `max_stored_bytes` is unset. A shorter
    /// interval tracks the disk more closely and costs a filesystem query
    /// per interval; a longer one lets the store overshoot the floor by
    /// more blobs. Defaults to 64.
    pub free_space_recheck_writes: NonZeroU32,

    /// Seconds a client may take to send a request's headers before the
    /// connection is dropped.
    pub header_read_timeout_secs: NonZeroU64,

    /// Seconds a whole exchange may take, from the request's first byte to
    /// the response's last byte delivered. A handler still running at the
    /// limit is answered `408`; a client that drips its request or its read
    /// of the response is cut off a second later.
    pub request_timeout_secs: NonZeroU64,

    /// Seconds a connection may sit with no byte read or written, a
    /// keep-alive between requests included, before it is closed.
    pub idle_timeout_secs: NonZeroU64,

    /// The most connections served at once. At the cap the server stops
    /// accepting, so a new client waits in the kernel's accept queue until
    /// a connection ends. Unset, it is the cores available times 512, as
    /// nginx's `worker_processes auto` times its 512 `worker_connections`.
    #[serde(default)]
    pub max_connections: Option<NonZeroU64>,
}

impl LimitsConfig {
    /// The connection cap in force: the configured one, else the cores
    /// available times 512.
    #[must_use]
    pub fn max_connections(&self) -> usize {
        self.max_connections.map_or_else(
            || std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get) * 512,
            |n| usize::try_from(n.get()).unwrap_or(usize::MAX),
        )
    }
}

/// A token-bucket rate: `per_second` cells replenished each second, up to a
/// `burst` capacity. Deserialized from a `{ per_second = N, burst = N }`
/// inline TOML table.
///
/// Unlike the `NonZeroU64` caps above (a zero there silently bricks every
/// request or every principal's first commit, so it fails to deserialize), a
/// `0` here is deliberately clamped to
/// the tightest live bucket rather than rejected: see `rate_limit`'s
/// `quota()` for the clamp and its rationale. A misconfigured rate stays
/// functional (merely very strict) rather than bricking writes, so it is
/// loosened, not refused.
#[derive(Debug, Clone, Copy, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateBucket {
    /// Sustained replenishment rate in requests per second.
    pub per_second: u32,
    /// Bucket capacity -- the largest instantaneous burst admitted.
    pub burst: u32,
}

/// The default caps are nonzero literals.
const NONZERO: &str = "nonzero literal";

impl Default for LimitsConfig {
    fn default() -> Self {
        // Conservative but comfortably above any legitimate single-client
        // burst: a real flood trips these, ordinary traffic never does. All
        // overridable per deployment.
        let reads = RateBucket {
            per_second: 100,
            burst: 200,
        };
        let writes = RateBucket {
            per_second: 50,
            burst: 100,
        };
        Self {
            max_body_bytes: NonZeroU64::new(2 * 1024 * 1024).expect(NONZERO),
            count_quota: NonZeroU64::new(1_000_000).expect(NONZERO),
            per_ip: reads,
            read: reads,
            push: writes,
            login: writes,
            revoke: writes,
            max_dead_keys: NonZeroU64::new(1_000_000).expect(NONZERO),
            max_action_bytes: NonZeroU64::new(64 * 1024).expect(NONZERO),
            max_embed_visits: NonZeroU64::new(256).expect(NONZERO),
            max_embed_located: NonZeroU64::new(16).expect(NONZERO),
            max_stored_bytes: None,
            free_space_recheck_writes: NonZeroU32::new(
                cyphr_storage::engine::DEFAULT_RECHECK_EVERY_WRITES,
            )
            .expect(NONZERO),
            header_read_timeout_secs: NonZeroU64::new(10).expect(NONZERO),
            request_timeout_secs: NonZeroU64::new(60).expect(NONZERO),
            idle_timeout_secs: NonZeroU64::new(120).expect(NONZERO),
            max_connections: None,
        }
    }
}

/// Admission policy for new-principal residency (see `admission`).
///
/// Selected by the `policy` tag of the `[admission]` TOML table. `Open`
/// (the default) installs no fence at all -- a bare server is permissionless.
///
/// Deserialized through [`AdmissionWire`] so that unknown keys are refused
/// even under `policy = "open"`: serde's internally tagged enums ignore
/// every key a *unit* variant does not name, which would let a misspelled
/// `polcy = "invite"` silently fall back to open admission.
#[derive(Debug, Clone, Default, serde::Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "lowercase", from = "AdmissionWire")]
pub enum AdmissionConfig {
    /// No admission fence. The layer is absent, not an always-pass
    /// middleware; a new principal may take up residency without a token.
    #[default]
    Open,

    /// Single-use invite tokens. `tokens_path` is a deployment-managed file
    /// of `sha256(token)` hex lines; a new-principal genesis push must carry
    /// an `X-Cyphr-Invite` token whose hash is in that file and unspent.
    ///
    /// Single-use only by design; multi-use and expiring tokens are a
    /// deferred extension that fits this file+hash shape without a wire
    /// change -- see issue #117.
    Invite {
        /// Path to the deployment's `sha256(token)` hex-line file.
        tokens_path: PathBuf,
    },
}

/// Strict wire shape of [`AdmissionConfig`]: `Open` is a field-less struct
/// variant here so `deny_unknown_fields` applies to it.
#[derive(Deserialize)]
#[serde(tag = "policy", rename_all = "lowercase", deny_unknown_fields)]
enum AdmissionWire {
    Open {},
    Invite { tokens_path: PathBuf },
}

impl From<AdmissionWire> for AdmissionConfig {
    fn from(wire: AdmissionWire) -> Self {
        match wire {
            AdmissionWire::Open {} => Self::Open,
            AdmissionWire::Invite { tokens_path } => Self::Invite { tokens_path },
        }
    }
}

impl ServerConfig {
    /// Settings that start a server which can do nothing useful, said at
    /// start rather than discovered by a silent run.
    #[must_use]
    pub fn startup_warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if self.mode == ServerMode::Witness && self.gossip.peers.is_empty() {
            warnings.push(
                "witness mode with no upstream: `[gossip] peers` is empty, so this witness has \
                 nothing to witness",
            );
        }
        warnings
    }

    /// Whether a read of a principal this server does not hold fetches it
    /// from the peers: the setting when given, else the mode's default
    /// (a witness does, a service does not).
    #[must_use]
    pub fn fetches_on_read(&self) -> bool {
        self.gossip
            .fetch_on_read
            .unwrap_or(self.mode == ServerMode::Witness)
    }

    /// The `record/` subtree: every store the server was told and cannot
    /// recover if lost (ADR-0002 Decision 1). Every durable-store
    /// construction site under `record/` joins onto this, so the grouping
    /// has exactly one place asserting where `record/` sits.
    pub fn record_dir(&self) -> PathBuf {
        self.data_dir.join(RECORD_DIR_NAME)
    }

    /// The blob database's path -- coz blobs, commit manifests, and every
    /// principal's EML commit-tree keyspaces (ADR-0002 Decision 1, 6: the
    /// EML commit tree is record data, not a derived projection).
    pub fn blobs_dir(&self) -> PathBuf {
        self.record_dir().join("blobs")
    }

    /// The index database's path -- the sole derived-class member
    /// (ADR-0002 Decision 1, 6). Unchanged by the `record/` regroup: it
    /// stays a direct sibling of `record/`, the only directory an operator
    /// may ever `rm -rf`.
    pub fn index_dir(&self) -> PathBuf {
        self.data_dir.join("index")
    }
}

/// The `record/` subtree's directory name (ADR-0002 Decision 1) -- the
/// single spelling every construction site under `record/` joins onto.
pub const RECORD_DIR_NAME: &str = "record";

/// The longest a login session may live: an hour.
pub const MAX_SESSION_TTL_SECS: i64 = 60 * 60;

/// The audience a server accepts logins for and how long its sessions
/// live, checked as one rule where a config is loaded and where state is
/// built: a session lifetime out of range is refused, not quietly bent to
/// the nearest one the operator did not ask for, and an audience without a
/// signing key is refused, because the server could not issue the token that
/// names it.
///
/// # Errors
///
/// [`ConfigError::SessionTtl`] or [`ConfigError::AudienceWithoutKey`].
pub fn signing_and_ttl(
    config: &ServerConfig,
) -> Result<(SigningPlan, crate::auth::token::SessionTtl), ConfigError> {
    let ttl = crate::auth::token::SessionTtl::new(config.session_ttl_secs)
        .map_err(|e| ConfigError::SessionTtl(e.0))?;
    let audience = config.audience.clone().map(crate::auth::Audience::new);
    let plan = match (&config.signing_key_path, audience) {
        (Some(key_path), audience) => SigningPlan::Keyed {
            key_path: key_path.clone(),
            audience,
        },
        (None, None) => SigningPlan::Keyless,
        (None, Some(_)) => return Err(ConfigError::AudienceWithoutKey),
    };
    Ok((plan, ttl))
}

/// What a config says the server signs with: no key, or a key and the
/// audience it signs tokens for. An audience without a key is not a plan.
#[derive(Debug)]
pub enum SigningPlan {
    /// No signing key.
    Keyless,
    /// A signing key at `key_path`.
    Keyed {
        /// Where the key is read from.
        key_path: PathBuf,
        /// The audience logins must name; without one no login succeeds.
        audience: Option<crate::auth::Audience>,
    },
}

fn default_session_ttl_secs() -> i64 {
    cyphr_net::login::DEFAULT_SESSION_TTL_SECS
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:3000".into(),
            transport_listen: None,
            data_dir: PathBuf::from("./data"),
            log_format: LogFormat::Pretty,
            mode: ServerMode::Service,
            signing_key_path: None,
            audience: None,
            session_ttl_secs: default_session_ttl_secs(),
            allow_cleartext_upstream: false,
            gossip: GossipConfig::default(),
            accept_data_actions: default_accept_data_actions(),
            admission: AdmissionConfig::default(),
            limits: LimitsConfig::default(),
        }
    }
}

fn default_accept_data_actions() -> bool {
    true
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable, colorized output (development).
    Pretty,
    /// Structured JSON (production).
    Json,
}

/// Server operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerMode {
    /// Accept and validate principals' writes (`/push`): third-party
    /// service storage (SPEC 16.2). The default.
    Service,
    /// Refuse writes; keep copies of principals' state and follow the
    /// configured peers through gossip (SPEC 2.2.14).
    Witness,
}

// ========================================================================
// Configuration resolution
// ========================================================================

/// Merge configuration layers: defaults → TOML → env/CLI.
///
/// Figment handles layers 1-2 (defaults, TOML file). Clap handles
/// layers 3-4 (env vars, CLI flags) — its internal precedence is
/// CLI > env > default, matching the desired order.
pub fn resolve_config(cli: &Cli) -> Result<ServerConfig, ConfigError> {
    use figment::Figment;
    use figment::providers::{Format, Serialized, Toml};

    // Layer 1: compiled defaults.
    let mut figment = Figment::new().merge(Serialized::defaults(ServerConfig::default()));

    // Layer 2: TOML config file. One the operator named must exist: a
    // typo'd path otherwise runs the server on defaults and says nothing.
    match &cli.config {
        Some(path) if !path.exists() => {
            return Err(ConfigError::MissingConfigFile(path.clone()));
        },
        Some(path) => figment = figment.merge(Toml::file(path)),
        None if Path::new(DEFAULT_CONFIG_FILE).exists() => {
            figment = figment.merge(Toml::file(DEFAULT_CONFIG_FILE));
        },
        None => {},
    }

    let mut config: ServerConfig = figment
        .extract()
        .map_err(|e| ConfigError::Figment(Box::new(e)))?;

    // Layers 3-4: env → CLI (clap resolves CLI > env internally).
    if let Command::RotateKey(ref args) | Command::Init(ref args) = cli.command {
        if let Some(ref data_dir) = args.data_dir {
            config.data_dir = data_dir.clone();
        }
        if let Some(ref signing_key_path) = args.signing_key_path {
            config.signing_key_path = Some(signing_key_path.clone());
        }
    }
    if let Command::Unpin {
        data_dir: Some(ref data_dir),
        ..
    } = cli.command
    {
        config.data_dir = data_dir.clone();
    }
    if let Command::Backup { ref ops, .. }
    | Command::Restore { ref ops, .. }
    | Command::VerifyAll { ref ops } = cli.command
    {
        if let Some(ref data_dir) = ops.data_dir {
            config.data_dir = data_dir.clone();
        }
        if let Some(ref signing_key_path) = ops.signing_key_path {
            config.signing_key_path = Some(signing_key_path.clone());
        }
    }
    if let Command::Serve(ref args) = cli.command {
        if let Some(ref listen) = args.listen {
            config.listen = listen.clone();
        }
        if let Some(ref transport_listen) = args.transport_listen {
            config.transport_listen = Some(transport_listen.clone());
        }
        if let Some(ref data_dir) = args.data_dir {
            config.data_dir = data_dir.clone();
        }
        if let Some(log_format) = args.log_format {
            config.log_format = log_format;
        }
        if let Some(mode) = args.mode {
            config.mode = mode;
        }
        if let Some(ref signing_key_path) = args.signing_key_path {
            config.signing_key_path = Some(signing_key_path.clone());
        }
        if let Some(ref audience) = args.audience {
            config.audience = Some(audience.clone());
        }
        if let Some(ttl) = args.session_ttl_secs {
            config.session_ttl_secs = ttl;
        }
        if !args.gossip_peers.is_empty() {
            config.gossip.peers = args.gossip_peers.clone();
        }
        if let Some(on) = args.gossip_fetch_on_read {
            config.gossip.fetch_on_read = Some(on);
        }
        if let Some(interval) = args.gossip_interval_secs {
            config.gossip.interval_secs = interval;
        }
        if args.allow_cleartext_upstream {
            config.allow_cleartext_upstream = true;
        }
    }

    // An upstream the server would dial in cleartext is refused here, at
    // startup, rather than discovered as a stalled sync.
    if config.gossip.interval_secs == 0 {
        return Err(ConfigError::GossipIntervalZero);
    }
    // A session lifetime out of range is refused, not quietly bent to the
    // nearest one the operator did not ask for.
    signing_and_ttl(&config)?;
    for url in &config.gossip.peers {
        cyphr_net::HttpConnector::check_url(url, config.allow_cleartext_upstream).map_err(
            |source| match source {
                cyphr_net::ConnectError::CleartextRefused { host } => {
                    ConfigError::CleartextUpstream {
                        url: url.to_owned(),
                        host,
                    }
                },
                other => ConfigError::UpstreamUrl {
                    url: url.to_owned(),
                    reason: other.to_string(),
                },
            },
        )?;
    }

    Ok(config)
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A configuration file named with `--config` does not exist.
    #[error("configuration file {} does not exist", .0.display())]
    MissingConfigFile(PathBuf),

    /// Figment extraction failed (bad TOML, type mismatch, etc.).
    #[error("configuration: {0}")]
    Figment(Box<figment::Error>),

    /// A gossip peer is plain
    /// `http://` to a host that is not loopback.
    #[error(
        "upstream {url} is plain http to non-loopback host `{host}`: a tip report or patch could \
         be rewritten in transit; use https, or set `allow_cleartext_upstream = true` \
         (--allow-cleartext-upstream) to accept that"
    )]
    CleartextUpstream {
        /// The configured URL.
        url: String,
        /// The host it names.
        host: String,
    },

    /// An upstream URL is not a usable `http(s)://host` URL.
    #[error("upstream {url} is not usable: {reason}")]
    UpstreamUrl {
        /// The configured URL.
        url: String,
        /// Why it cannot be used.
        reason: String,
    },

    /// `[gossip] interval_secs = 0` was configured, which would spin the
    /// gossip loop.
    #[error("gossip.interval_secs is 0 -- set it to the seconds between gossip rounds")]
    GossipIntervalZero,

    /// The session lifetime is outside `1..=`[`MAX_SESSION_TTL_SECS`].
    #[error("session_ttl_secs {0} is outside 1..={MAX_SESSION_TTL_SECS}")]
    SessionTtl(i64),

    /// An audience is set but there is no signing key: the server accepts no
    /// logins without one.
    #[error(
        "an audience is set but there is no signing key: the server accepts no logins without one \
         (set `signing_key_path`)"
    )]
    AudienceWithoutKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid CLI args")
    }

    /// An empty configuration file in `dir`, so a test resolves from flags
    /// and defaults whatever the working directory holds.
    fn empty_config(dir: &tempfile::TempDir) -> String {
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "").expect("write config");
        path.to_str().expect("utf-8 path").to_owned()
    }

    /// Backs: operator-visible `--signing-key` flag reaches `ServerConfig` (a keyed server is only
    /// reachable via it). Unit: `serve()` boots a socket; the CLI-to-config resolution is a pure
    /// function.
    #[test]
    fn serve_with_signing_key_flag_resolves_the_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse(&[
            "cyphr-server",
            "--config",
            &empty_config(&dir),
            "serve",
            "--signing-key-path",
            "/etc/cyphr/signing-key.json",
        ]);
        let config = resolve_config(&cli).expect("resolve succeeds");
        assert_eq!(
            config.signing_key_path,
            Some(PathBuf::from("/etc/cyphr/signing-key.json"))
        );
    }

    /// Backs: operator-visible `--audience` flag reaches `ServerConfig` (sign-on audience binding,
    /// SPEC 17.2). Unit: `serve()` boots a socket; the CLI-to-config resolution is a pure function.
    #[test]
    fn serve_with_audience_flag_resolves_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse(&[
            "cyphr-server",
            "--config",
            &empty_config(&dir),
            "serve",
            "--signing-key-path",
            "/etc/cyphr/signing-key.json",
            "--audience",
            "cyphr.me",
        ]);
        let config = resolve_config(&cli).expect("resolve succeeds");
        assert_eq!(config.audience, Some("cyphr.me".to_string()));
    }

    /// Regression: `--config` naming a file that does not exist was
    /// ignored, so a typo'd path ran the server on compiled defaults with
    /// no word of it. Red if a missing named file resolves.
    #[test]
    fn a_named_config_file_that_does_not_exist_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("typo.toml");
        let cli = parse(&[
            "cyphr-server",
            "--config",
            missing.to_str().expect("utf-8"),
            "serve",
        ]);
        assert!(matches!(
            resolve_config(&cli),
            Err(ConfigError::MissingConfigFile(path)) if path == missing
        ));
    }

    /// Build a `Cli` for `serve` pointing at a TOML file carrying the given
    /// `[admission]` table body.
    fn parse_with_admission_table(tmp: &std::path::Path, admission_table: &str) -> Cli {
        let config_path = tmp.join("cyphr-server.toml");
        std::fs::write(&config_path, admission_table).expect("write config");
        Cli {
            config: Some(config_path),
            command: Command::Serve(ServeArgs {
                listen: None,
                transport_listen: None,
                data_dir: None,
                log_format: None,
                mode: None,
                signing_key_path: None,
                audience: None,
                session_ttl_secs: None,
                gossip_peers: Vec::new(),
                gossip_interval_secs: None,
                gossip_fetch_on_read: None,
                allow_cleartext_upstream: false,
            }),
        }
    }

    /// Proof-of-work admission was removed; a deployment config still naming
    /// it must fail loudly at resolution, never fall back to another policy
    /// (which would silently change who may take up residency). Scenario:
    /// the operator's stale config file against the current binary.
    #[test]
    fn removed_pow_policy_is_a_config_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cli = parse_with_admission_table(
            tmp.path(),
            "[admission]\npolicy = \"pow\"\ndifficulty = 18\n",
        );
        let result = resolve_config(&cli);
        assert!(
            matches!(&result, Err(ConfigError::Figment(e)) if e.to_string().contains("pow")),
            "a config naming the removed pow policy must be a typed config error, got: {result:?}"
        );
    }

    /// The `[gossip]` table takes a peer as a URL, and the mode sets
    /// whether a read fetches (on for a witness, off for a service) unless
    /// `fetch_on_read` says otherwise. Scenario: an operator's TOML file
    /// resolved against each mode.
    #[test]
    fn peers_are_urls_and_the_mode_sets_fetch_on_read() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let peers = "peers = [\"http://127.0.0.1:1\", \"http://127.0.0.1:2\"]";
        let resolve = |top: &str, gossip: &str| {
            let toml = format!("{top}\n[gossip]\n{gossip}\n{peers}\n");
            resolve_config(&parse_with_admission_table(tmp.path(), &toml)).expect("resolves")
        };

        let service = resolve("", "");
        assert_eq!(service.gossip.peers[0], "http://127.0.0.1:1");
        assert_eq!(service.gossip.peers[1], "http://127.0.0.1:2");
        assert!(!service.fetches_on_read());
        assert!(resolve("mode = \"witness\"", "").fetches_on_read());
        assert!(!resolve("mode = \"witness\"", "fetch_on_read = false").fetches_on_read());
        assert!(resolve("", "fetch_on_read = true").fetches_on_read());
    }
}
