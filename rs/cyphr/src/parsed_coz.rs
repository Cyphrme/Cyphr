//! ParsedCoz types for Auth State mutations.
//!
//! Per SPEC §4.2, cozies are signed Coz messages that mutate Auth State.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use coz::{Czd, Pay, Thumbprint};

use crate::error::{Error, Result};
use crate::key::Key;
use crate::merge::MergeClaim;
use crate::nonce::{Nonce, NonceLevel};
use crate::state::{AuthRoot, DataRoot, PrincipalRoot};

// ============================================================================
// ParsedCoz Types (SPEC §4.2)
// ============================================================================

/// Type path suffixes for Cyphr cozies (SPEC §7.2).
///
/// Each constant is a protocol-qualified suffix: `cyphr/<noun>/<verb>`.
/// The full typ is constructed at the call site as `{authority}/{suffix}`,
/// where authority is the deployment domain (e.g., `cyphr.me`).
///
/// Parsers match via [`typ::has_suffix`], which stays authority-agnostic but
/// demands a `/` between the authority and the suffix, so a typ such as
/// `cyphr.me/xcyphr/key/create` is not read as `key/create`.
pub mod typ {
    use crate::nonce::NonceLevel;

    /// `<authority>/cyphr/key/create` - Create a new key (Level 3+)
    pub const KEY_CREATE: &str = "cyphr/key/create";
    /// `<authority>/cyphr/key/delete` - Remove key without invalidation (Level 3+)
    pub const KEY_DELETE: &str = "cyphr/key/delete";
    /// `<authority>/cyphr/key/replace` - Atomic key swap (Level 2+)
    pub const KEY_REPLACE: &str = "cyphr/key/replace";
    /// `<authority>/cyphr/key/revoke` - Revoke a key (Level 1+ self, Level 3+ other)
    pub const KEY_REVOKE: &str = "cyphr/key/revoke";
    /// `<authority>/cyphr/principal/create` - Explicit genesis finalization (Level 3+)
    pub const PRINCIPAL_CREATE: &str = "cyphr/principal/create";
    /// `<authority>/cyphr/commit/create` - Finalize a commit (Arrow finality)
    pub const COMMIT_CREATE: &str = "cyphr/commit/create";
    /// `<authority>/cyphr/principal/delete` - Close a principal (Level 3+, SPEC §11.4)
    pub const PRINCIPAL_DELETE: &str = "cyphr/principal/delete";
    /// `<authority>/cyphr/principal/merge` - Source side of an explicit merge (SPEC 11.5.1)
    pub const MERGE: &str = "cyphr/principal/merge";
    /// `<authority>/cyphr/principal/merge-ack` - Target side of an explicit merge (SPEC 11.5.1)
    pub const MERGE_ACK: &str = "cyphr/principal/merge-ack";
    /// `<authority>/cyphr/freeze/create` - Self-freeze (SPEC §14.9.1)
    pub const FREEZE_CREATE: &str = "cyphr/freeze/create";
    /// `<authority>/cyphr/freeze/delete` - Thaw (SPEC §14.9.3)
    pub const FREEZE_DELETE: &str = "cyphr/freeze/delete";
    /// `<authority>/cyphr/ds/create` - Set DR in the Principal Tree to its `id` (SPEC 4.8.2)
    pub const DS_CREATE: &str = "cyphr/ds/create";
    /// `<authority>/cyphr/nonce/create` - Insert a nonce at the Principal Root (SPEC §10.1)
    pub const NONCE_CREATE_PR: &str = "cyphr/nonce/create";
    /// `<authority>/cyphr/nonce/delete` - Remove a nonce at the Principal Root
    pub const NONCE_DELETE_PR: &str = "cyphr/nonce/delete";
    /// `<authority>/cyphr/AT/nonce/create` - Insert a nonce at the root of AT
    pub const NONCE_CREATE_AT: &str = "cyphr/AT/nonce/create";
    /// `<authority>/cyphr/AT/nonce/delete` - Remove a nonce at the root of AT
    pub const NONCE_DELETE_AT: &str = "cyphr/AT/nonce/delete";
    /// `<authority>/cyphr/AT/KT/nonce/create` - Insert a nonce at the root of KT
    pub const NONCE_CREATE_KT: &str = "cyphr/AT/KT/nonce/create";
    /// `<authority>/cyphr/AT/KT/nonce/delete` - Remove a nonce at the root of KT
    pub const NONCE_DELETE_KT: &str = "cyphr/AT/KT/nonce/delete";

    /// Classify a nonce `typ` as (level, is_create), or `None` if it is not
    /// one of the six nonce paths (SPEC §10.1).
    pub fn nonce_path(typ: &str) -> Option<(NonceLevel, bool)> {
        [
            (NONCE_CREATE_PR, NonceLevel::Pr, true),
            (NONCE_DELETE_PR, NonceLevel::Pr, false),
            (NONCE_CREATE_AT, NonceLevel::At, true),
            (NONCE_DELETE_AT, NonceLevel::At, false),
            (NONCE_CREATE_KT, NonceLevel::Kt, true),
            (NONCE_DELETE_KT, NonceLevel::Kt, false),
        ]
        .into_iter()
        .find(|(suffix, ..)| has_suffix(typ, suffix))
        .map(|(_, level, create)| (level, create))
    }

    /// Returns true if `typ` is a transaction kind of the core kind table
    /// (every [`CozKind`](super::CozKind): key, principal, commit, merge,
    /// freeze and nonce kinds) rather than a data action.
    ///
    /// Canonical predicate: replay routes every coz by it, so no consumer
    /// keeps a typ list of its own that could drift from the parser.
    pub fn is_transaction(typ: &str) -> bool {
        tag(typ).is_some()
    }

    /// The kind a `typ` names, before its payload is read. The one table
    /// [`is_transaction`] and the parser both read, so a kind cannot be
    /// routed as a transaction and then fail to parse as one, or the
    /// reverse.
    #[derive(Clone, Copy)]
    pub(super) enum Tag {
        KeyCreate,
        KeyDelete,
        KeyReplace,
        KeyRevoke,
        PrincipalCreate,
        CommitCreate,
        PrincipalDelete,
        Merge,
        MergeAck,
        FreezeCreate,
        FreezeDelete,
        DsCreate,
        /// A nonce path: its level, and whether it creates.
        Nonce(NonceLevel, bool),
    }

    /// The [`Tag`] of `typ`, or `None` when it names no transaction kind.
    pub(super) fn tag(typ: &str) -> Option<Tag> {
        const TABLE: [(&str, Tag); 12] = [
            (KEY_CREATE, Tag::KeyCreate),
            (KEY_DELETE, Tag::KeyDelete),
            (KEY_REPLACE, Tag::KeyReplace),
            (KEY_REVOKE, Tag::KeyRevoke),
            (PRINCIPAL_CREATE, Tag::PrincipalCreate),
            (COMMIT_CREATE, Tag::CommitCreate),
            (PRINCIPAL_DELETE, Tag::PrincipalDelete),
            (MERGE, Tag::Merge),
            (MERGE_ACK, Tag::MergeAck),
            (FREEZE_CREATE, Tag::FreezeCreate),
            (FREEZE_DELETE, Tag::FreezeDelete),
            (DS_CREATE, Tag::DsCreate),
        ];
        TABLE
            .iter()
            .find(|(suffix, _)| has_suffix(typ, suffix))
            .map(|(_, tag)| *tag)
            .or_else(|| nonce_path(typ).map(|(level, create)| Tag::Nonce(level, create)))
    }

    /// Data actions the protocol itself defines, in the protocol namespace
    /// (SPEC 13.5.1): a witness registration. Any other typ there is
    /// reserved for a protocol act this core does not implement.
    const PROTOCOL_DATA_ACTIONS: [&str; 2] = [
        "cyphr/witness/register/create",
        "cyphr/witness/register/delete",
    ];

    /// Returns true if `typ` is in the protocol namespace: `cyphr/...`, or
    /// one path unit then `cyphr/...`. An empty unit counts: `/cyphr/...`
    /// is no valid typ (SPEC 7.3) and must not pass as opaque data.
    pub fn is_protocol_namespace(typ: &str) -> bool {
        typ.starts_with("cyphr/")
            || typ
                .split_once('/')
                .is_some_and(|(_, rest)| rest.starts_with("cyphr/"))
    }

    /// Returns true if `typ` may be recorded as a data action: it is not a
    /// transaction, and is either outside the protocol namespace or one of
    /// the data actions the protocol defines.
    pub fn is_data_action(typ: &str) -> bool {
        !is_transaction(typ)
            && (!is_protocol_namespace(typ)
                || PROTOCOL_DATA_ACTIONS
                    .iter()
                    .any(|suffix| has_suffix(typ, suffix)))
    }

    /// Returns true if `typ` introduces new key material into the Auth State
    /// (`key/create` or `key/replace`).
    ///
    /// Canonical predicate: callers MUST use this rather than re-deriving the
    /// same classification from hardcoded typ substrings.
    pub fn is_key_introducing(typ: &str) -> bool {
        has_suffix(typ, KEY_CREATE) || has_suffix(typ, KEY_REPLACE)
    }

    /// Returns true if `typ` is exactly `suffix` (SPEC §7.3: with the
    /// protocol itself as authority) or `<authority>/<suffix>` for a
    /// non-empty authority that is a single path unit (SPEC `auth`: "the
    /// first path unit"). The suffix must start at a path-segment boundary,
    /// or a foreign segment that merely ends in the suffix text would
    /// classify, and an authority of several units is not read as a core
    /// authority followed by more path.
    pub fn has_suffix(typ: &str, suffix: &str) -> bool {
        typ == suffix
            || typ
                .strip_suffix(suffix)
                .and_then(|authority| authority.strip_suffix('/'))
                .is_some_and(|authority| !authority.is_empty() && !authority.contains('/'))
    }
}

/// ParsedCoz kind variants (SPEC §4.2).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CozKind {
    /// Create a new key (Level 3+) - SPEC §4.2.1
    KeyCreate {
        /// Thumbprint of key being created.
        id: Thumbprint,
    },

    /// Remove key without invalidation (Level 3+) - SPEC §4.2.2
    KeyDelete {
        /// Thumbprint of key being deleted.
        id: Thumbprint,
    },

    /// Atomic key swap (Level 2+) - SPEC §4.2.3
    KeyReplace {
        /// Thumbprint of new key.
        id: Thumbprint,
    },

    /// Self-revoke (Level 1+) - SPEC §4.2.4
    SelfRevoke {
        /// Revocation timestamp.
        rvk: i64,
    },

    /// Principal creation (explicit genesis finalization) - SPEC §5.1
    PrincipalCreate {
        /// Final Auth State bundle identifier (becomes PR).
        id: AuthRoot,
    },
    /// Commit finality (Arrow) - SPEC §4.4
    CommitCreate {
        /// The arrow field = MR(pre, fwd_SR, TMR)
        arrow: crate::multihash::MultihashDigest,
    },

    /// Insert a nonce at a tree level - SPEC §10.1
    NonceCreate {
        /// Level the nonce is inserted at.
        level: NonceLevel,
        /// The nonce (`id`).
        nonce: Nonce,
    },

    /// Remove a nonce from a tree level - SPEC §10.1
    NonceDelete {
        /// Level the nonce is removed from.
        level: NonceLevel,
        /// The nonce (`id`).
        nonce: Nonce,
    },

    /// Close (Level 3+) - SPEC §11.4
    PrincipalDelete {
        /// Target Principal Root (the signer's own PR).
        id: PrincipalRoot,
    },

    /// Source signs a merge into another principal - SPEC 11.5.1
    Merge(MergeClaim),

    /// Target signs the acceptance of a merge - SPEC 11.5.1
    MergeAck(MergeClaim),

    /// Self-freeze - SPEC §14.9.1
    FreezeCreate {
        /// Targeted Principal Root (the signer's own PR).
        id: PrincipalRoot,
    },

    /// Thaw - SPEC §14.9.3
    FreezeDelete {
        /// Targeted Principal Root (the signer's own PR).
        id: PrincipalRoot,
    },

    /// Include the Data Tree's root into the Principal Tree - SPEC 4.8.2
    DataRootCreate {
        /// The DR the signer commits to; DR becomes this value.
        id: DataRoot,
    },
}

/// How a kind meets a Deleted principal (SPEC 11.4: "no transactions or
/// actions are possible on a closed account").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeletedRule {
    /// Passes the gate and answers from its own arm: `principal/delete` is
    /// `AlreadyDeleted`, `freeze/delete` is `NotFrozen` (Deleted clears
    /// Frozen).
    Exempt,
    /// The mandatory finalizer of every commit: passes only in the commit
    /// that applied the delete, so that commit can close, and not in a
    /// later one.
    ExemptIfPending,
    /// Refused with `AlreadyDeleted`.
    Gated,
}

/// What the lifecycle gate lets a kind through (SPEC 2.3.2, 11.2, 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gate {
    /// How the kind meets a Deleted principal. Judged before `frozen_exempt`.
    pub(crate) deleted: DeletedRule,
    /// Whether a Frozen principal takes the kind: the lifecycle kinds
    /// manage freezing themselves, and `commit/create` finalizes the commit
    /// that froze or thawed.
    pub(crate) frozen_exempt: bool,
}

impl CozKind {
    /// The kind's lifecycle gate.
    ///
    /// One exhaustive match, so a new kind must be classified here (a
    /// compile error otherwise) rather than inherit "gated" from a
    /// wildcard on this security-critical check.
    pub(crate) fn gate(&self) -> Gate {
        let gate = |deleted, frozen_exempt| Gate {
            deleted,
            frozen_exempt,
        };
        match self {
            CozKind::PrincipalDelete { .. } | CozKind::FreezeDelete { .. } => {
                gate(DeletedRule::Exempt, true)
            },
            CozKind::FreezeCreate { .. } => gate(DeletedRule::Gated, true),
            CozKind::CommitCreate { .. } => gate(DeletedRule::ExemptIfPending, true),
            CozKind::KeyCreate { .. }
            | CozKind::KeyDelete { .. }
            | CozKind::KeyReplace { .. }
            | CozKind::SelfRevoke { .. }
            | CozKind::NonceCreate { .. }
            | CozKind::NonceDelete { .. }
            | CozKind::Merge(_)
            | CozKind::MergeAck(_)
            | CozKind::PrincipalCreate { .. }
            | CozKind::DataRootCreate { .. } => gate(DeletedRule::Gated, false),
        }
    }
}

impl std::fmt::Display for CozKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CozKind::KeyCreate { .. } => write!(f, "{}", typ::KEY_CREATE),
            CozKind::KeyDelete { .. } => write!(f, "{}", typ::KEY_DELETE),
            CozKind::KeyReplace { .. } => write!(f, "{}", typ::KEY_REPLACE),
            CozKind::SelfRevoke { .. } => write!(f, "{}", typ::KEY_REVOKE),
            CozKind::PrincipalCreate { .. } => write!(f, "{}", typ::PRINCIPAL_CREATE),
            CozKind::CommitCreate { .. } => write!(f, "{}", typ::COMMIT_CREATE),
            CozKind::NonceCreate { level, .. } => write!(f, "{}/nonce/create", level.path()),
            CozKind::NonceDelete { level, .. } => write!(f, "{}/nonce/delete", level.path()),
            CozKind::PrincipalDelete { .. } => write!(f, "{}", typ::PRINCIPAL_DELETE),
            CozKind::Merge(_) => write!(f, "{}", typ::MERGE),
            CozKind::MergeAck(_) => write!(f, "{}", typ::MERGE_ACK),
            CozKind::FreezeCreate { .. } => write!(f, "{}", typ::FREEZE_CREATE),
            CozKind::FreezeDelete { .. } => write!(f, "{}", typ::FREEZE_DELETE),
            CozKind::DataRootCreate { .. } => write!(f, "{}", typ::DS_CREATE),
        }
    }
}

// ============================================================================
// ParsedCoz
// ============================================================================

/// A coz parsed into a kind and its fields.
///
/// [`verify_coz`](crate::verify_coz) builds one after checking the
/// signature; [`from_pay`](Self::from_pay) builds one without. Fields are
/// crate-internal, and only a [`VerifiedCoz`](crate::VerifiedCoz) applies
/// to a chain.
#[derive(Debug, Clone)]
pub struct ParsedCoz {
    /// ParsedCoz kind.
    pub(crate) kind: CozKind,
    /// Signer's thumbprint.
    pub(crate) signer: Thumbprint,
    /// ParsedCoz timestamp.
    pub(crate) now: i64,
    /// Coz digest (unique identifier).
    pub(crate) czd: Czd,
    /// Hash algorithm associated with the signing key.
    /// Used for cross-algorithm state computation (MHMR).
    pub(crate) hash_alg: crate::state::HashAlg,
    /// Arrow field from `arrow` field (present on terminal commit coz only).
    ///
    /// Per SPEC §4.4, the last coz in a commit contains `"arrow":<MR(pre, fwd, TMR)>`.
    pub(crate) arrow: Option<crate::multihash::MultihashDigest>,
    /// Raw Coz message for storage/export.
    pub(crate) raw: SignedCoz,
}

impl ParsedCoz {
    /// Parse a coz from a [`Pay`] message, without checking any signature.
    ///
    /// The result is not verified: the caller holds the `pay`'s signature
    /// check. The public apply path takes a [`VerifiedCoz`](crate::VerifiedCoz),
    /// so an unverified `ParsedCoz` cannot enter a chain.
    ///
    /// Note: Prefer using `verify_coz` which ensures consistency.
    ///
    /// # Errors
    ///
    /// Returns `Error::MalformedPayload` if required fields are missing.
    pub fn from_pay(
        pay: &Pay,
        czd: Czd,
        hash_alg: crate::state::HashAlg,
        raw: SignedCoz,
    ) -> Result<Self> {
        let signer = pay.tmb.clone().ok_or(Error::MalformedPayload)?;
        let now = pay.now.ok_or(Error::MalformedPayload)?;
        let typ = pay.typ.as_ref().ok_or(Error::MalformedPayload)?;

        let kind = Self::parse_kind(pay, typ, hash_alg)?;
        // SPEC 4.3: `arrow` belongs to `commit/create` alone, which is how a
        // commit is finalized. A coz of any other typ carrying it would read
        // as a finalizer (`Transaction::is_commit`) without being one.
        let arrow = match &kind {
            CozKind::CommitCreate { arrow } => Some(arrow.clone()),
            _ if pay.extra.contains_key("arrow") => return Err(Error::MalformedPayload),
            _ => None,
        };
        Ok(Self {
            kind,
            signer,
            now,
            czd,
            hash_alg,
            arrow,
            raw,
        })
    }

    /// Get the coz kind.
    pub fn kind(&self) -> &CozKind {
        &self.kind
    }

    /// Get the signer's thumbprint.
    pub fn signer(&self) -> &Thumbprint {
        &self.signer
    }

    /// Get the coz timestamp.
    pub fn now(&self) -> i64 {
        self.now
    }

    /// Get the Coz digest.
    pub fn czd(&self) -> &Czd {
        &self.czd
    }

    /// Get the raw Coz message for storage/export.
    pub fn raw(&self) -> &SignedCoz {
        &self.raw
    }

    /// Get the hash algorithm associated with the signing key.
    pub fn hash_alg(&self) -> crate::state::HashAlg {
        self.hash_alg
    }

    /// Get the arrow if this is a terminal (finalizing) coz.
    ///
    /// Per SPEC §4.4, only the last coz in a commit has `"arrow":<Digest>`.
    pub fn arrow(&self) -> Option<&crate::multihash::MultihashDigest> {
        self.arrow.as_ref()
    }

    /// Parse the coz kind from typ and payload fields.
    fn parse_kind(pay: &Pay, typ: &str, hash_alg: crate::state::HashAlg) -> Result<CozKind> {
        use typ::Tag;
        match typ::tag(typ).ok_or(Error::MalformedPayload)? {
            Tag::KeyCreate => Ok(CozKind::KeyCreate {
                id: Self::extract_id(pay)?,
            }),
            Tag::KeyDelete => Ok(CozKind::KeyDelete {
                id: Self::extract_id(pay)?,
            }),
            Tag::KeyReplace => Ok(CozKind::KeyReplace {
                id: Self::extract_id(pay)?,
            }),
            Tag::KeyRevoke => {
                // Self-revoke: signer revokes itself. `id` MUST be absent — the
                // signer IS the revoked key. Presence of `id` is a malformed payload.
                // [no-revoke-non-self]: non-self revoke is not permitted at any level.
                let rvk = pay.rvk.ok_or(Error::MalformedPayload)?;
                // SPEC §6.4: `rvk` is an integer in 1..=2^53-1 (the Coz
                // reference implementations reject only above 2^53-1).
                if !coz::is_valid_rvk(rvk) {
                    return Err(Error::MalformedPayload);
                }
                check_revoke_members(pay)?;
                Ok(CozKind::SelfRevoke { rvk })
            },
            // Genesis finalization (SPEC §5.1): `id` is final AS (becomes PR)
            Tag::PrincipalCreate => Ok(CozKind::PrincipalCreate {
                id: Self::extract_as(pay)?,
            }),
            Tag::CommitCreate => Ok(CozKind::CommitCreate {
                arrow: Self::extract_arrow(pay)?.ok_or(Error::MalformedPayload)?,
            }),
            Tag::PrincipalDelete => Ok(CozKind::PrincipalDelete {
                id: Self::extract_pr(pay)?,
            }),
            Tag::Merge => Ok(CozKind::Merge(Self::extract_merge_claim(pay)?)),
            Tag::MergeAck => Ok(CozKind::MergeAck(Self::extract_merge_claim(pay)?)),
            Tag::FreezeCreate => Ok(CozKind::FreezeCreate {
                id: Self::extract_pr(pay)?,
            }),
            Tag::FreezeDelete => Ok(CozKind::FreezeDelete {
                id: Self::extract_pr(pay)?,
            }),
            Tag::DsCreate => Ok(CozKind::DataRootCreate {
                id: DataRoot(Self::extract_tagged(pay)?),
            }),
            Tag::Nonce(level, create) => {
                let id = pay
                    .extra
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(Error::MalformedPayload)?;
                let nonce = Nonce::parse(id, hash_alg)?;
                Ok(if create {
                    CozKind::NonceCreate { level, nonce }
                } else {
                    CozKind::NonceDelete { level, nonce }
                })
            },
        }
    }

    /// Extract `id` field (target key thumbprint) from pay.extra. A
    /// thumbprint is a digest (SPEC 2.2.3), so a width no supported hash
    /// outputs is malformed.
    fn extract_id(pay: &Pay) -> Result<Thumbprint> {
        let id = Self::try_extract_id(pay).ok_or(Error::MalformedPayload)?;
        if crate::state::HASH_ALGS
            .iter()
            .any(|alg| alg.digest_size() == id.as_bytes().len())
        {
            Ok(id)
        } else {
            Err(Error::MalformedPayload)
        }
    }

    /// Try to extract `id` field, returning None if not present.
    fn try_extract_id(pay: &Pay) -> Option<Thumbprint> {
        let id_value = pay.extra.get("id")?;
        let id_str = id_value.as_str()?;
        let id_bytes = Base64UrlUnpadded::decode_vec(id_str).ok()?;
        Some(Thumbprint::from_bytes(id_bytes))
    }

    /// Extract `id` field as AuthRoot (for principal/create).
    ///
    /// Per SPEC §5.1, the `id` field in principal/create contains the
    /// Auth State bundle identifier. Expects `alg:digest` format.
    fn extract_as(pay: &Pay) -> Result<AuthRoot> {
        Self::extract_tagged(pay).map(AuthRoot)
    }

    /// Extract `id` field as PrincipalRoot (for the lifecycle transactions:
    /// `principal/delete`, `freeze/create`, `freeze/delete`).
    ///
    /// Per SPEC §11.4/§14.9, the `id` field on these three transactions is
    /// the signer's own target/targeted PR, in the same `alg:digest` tagged
    /// format as `principal/create`'s `id` -- this mirrors `extract_as`
    /// exactly, differing only in the wrapper type returned (`PrincipalRoot`
    /// rather than `AuthRoot`, matching what these transactions actually
    /// reference).
    fn extract_pr(pay: &Pay) -> Result<PrincipalRoot> {
        Self::extract_tagged(pay).map(PrincipalRoot)
    }

    /// Extract the `id` field as one tagged `alg:digest` digest, validating
    /// the algorithm and length (`principal/create`, the lifecycle
    /// transactions and `ds/create` share this form).
    fn extract_tagged(pay: &Pay) -> Result<crate::multihash::MultihashDigest> {
        use crate::multihash::MultihashDigest;
        use crate::state::TaggedDigest;

        let id_str = pay
            .extra
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or(Error::MalformedPayload)?;
        let tagged: TaggedDigest = id_str.parse().map_err(|_| Error::MalformedPayload)?;
        MultihashDigest::from_single(tagged.alg(), tagged.as_bytes().to_vec())
            .map_err(|_| Error::MalformedPayload)
    }

    /// Extract `merge_from` (a non-empty array of tagged PRs) and
    /// `merge_to_pr` (one tagged PR) for `principal/merge` and
    /// `principal/merge-ack`. Nothing is coerced: a bare string where a
    /// list belongs, an empty list, or a non-digest element is malformed.
    fn extract_merge_claim(pay: &Pay) -> Result<MergeClaim> {
        use crate::multihash::MultihashDigest;
        use crate::state::TaggedDigest;

        let tagged_pr = |v: &serde_json::Value| -> Result<PrincipalRoot> {
            let tagged: TaggedDigest = v
                .as_str()
                .ok_or(Error::MalformedPayload)?
                .parse()
                .map_err(|_| Error::MalformedPayload)?;
            Ok(PrincipalRoot(
                MultihashDigest::from_single(tagged.alg(), tagged.as_bytes().to_vec())
                    .map_err(|_| Error::MalformedPayload)?,
            ))
        };

        let from = pay
            .extra
            .get("merge_from")
            .and_then(serde_json::Value::as_array)
            .filter(|list| !list.is_empty())
            .ok_or(Error::MalformedPayload)?
            .iter()
            .map(tagged_pr)
            .collect::<Result<Vec<_>>>()?;
        let to_pr = tagged_pr(
            pay.extra
                .get("merge_to_pr")
                .ok_or(Error::MalformedPayload)?,
        )?;
        Ok(MergeClaim { from, to_pr })
    }

    // Extract optional `arrow` field.
    ///
    /// Per SPEC §4.4, the last coz in a commit contains `"arrow":<Digest>`
    /// in `alg:digest` format. Returns `Ok(None)` if the field is absent.
    fn extract_arrow(pay: &Pay) -> Result<Option<crate::multihash::MultihashDigest>> {
        use crate::multihash::MultihashDigest;
        use crate::state::TaggedDigest;

        let Some(arrow_value) = pay.extra.get("arrow") else {
            return Ok(None);
        };

        if arrow_value.is_boolean() {
            return Ok(None);
        }

        let arrow_str = arrow_value.as_str().ok_or(Error::MalformedPayload)?;
        let tagged: TaggedDigest = arrow_str.parse().map_err(|_| Error::MalformedPayload)?;

        Ok(Some(
            MultihashDigest::from_single(tagged.alg(), tagged.as_bytes().to_vec())
                .map_err(|_| Error::MalformedPayload)?,
        ))
    }
}

/// The members a revoke pay may and may not carry beyond `rvk` (SPEC 6.4),
/// one rule for the chain's `key/revoke` and the naked revoke: a present
/// `now` has the range of `rvk`, and `id`, which names another key, is not
/// a revoke member. An absent `now` is the caller's to judge.
pub(crate) fn check_revoke_members(pay: &Pay) -> Result<()> {
    if pay.now.is_some_and(|now| !coz::is_valid_rvk(now)) || pay.extra.contains_key("id") {
        return Err(Error::MalformedPayload);
    }
    Ok(())
}

// ============================================================================
// Key-agnostic header parsing
// ============================================================================

/// A minimal, key-agnostic view of a coz's `typ`/`tmb`/`now` header fields.
///
/// [`verify_coz`] requires the signer's [`Key`] up front (to verify the
/// signature and derive `hash_alg` from `key.alg`), and its internal call
/// into [`ParsedCoz::from_pay`] additionally requires `hash_alg` and a
/// [`Czd`] the caller has not necessarily computed yet. A caller that only
/// needs to classify an untrusted coz -- e.g. a storage engine deciding
/// how to route a submitted blob before it has resolved a `Key` at all --
/// has no lighter-weight primitive to reach for, and ends up hand-rolling
/// `pay.get("typ").and_then(...).unwrap_or(...)`-style extraction instead,
/// which silently substitutes a default for a missing or malformed field
/// rather than rejecting it.
#[derive(Debug, Clone)]
pub struct CozHeader {
    /// The coz's `typ` field, verbatim.
    pub typ: String,
    /// The coz's `tmb` field: the claimed signer's thumbprint. Not yet
    /// verified against any signature -- this is metadata extraction, not
    /// authentication.
    pub tmb: Thumbprint,
    /// The coz's `now` field: the claimed signing timestamp.
    pub now: i64,
}

/// A coz as it was signed: the `pay` bytes exactly as received and the
/// signature. Every emission of a coz (wire, proof, export, storage) writes
/// these bytes, because the signature covers the pay as written; a parsed
/// value of it, which loses number spelling and escapes, is only ever read.
#[derive(Debug, Clone)]
pub struct SignedCoz {
    pay_json: Vec<u8>,
    sig: Vec<u8>,
    pay: serde_json::Value,
    wire: Box<serde_json::value::RawValue>,
}

impl SignedCoz {
    /// The coz of `pay_json`, kept as received, and `sig`.
    ///
    /// # Errors
    ///
    /// `MalformedPayload` when `pay_json` is not a JSON object.
    pub fn new(pay_json: &[u8], sig: &[u8]) -> Result<Self> {
        let pay: serde_json::Value =
            serde_json::from_slice(pay_json).map_err(|_| Error::MalformedPayload)?;
        if !pay.is_object() {
            return Err(Error::MalformedPayload);
        }
        // Valid JSON is valid UTF-8, so the text below is the bytes given.
        let text = std::str::from_utf8(pay_json).map_err(|_| Error::MalformedPayload)?;
        let wire = serde_json::value::RawValue::from_string(format!(
            r#"{{"pay":{text},"sig":"{}"}}"#,
            Base64UrlUnpadded::encode_string(sig)
        ))
        .map_err(|_| Error::MalformedPayload)?;
        Ok(Self {
            pay_json: pay_json.to_vec(),
            sig: sig.to_vec(),
            pay,
            wire,
        })
    }

    /// The pay bytes as received, which the signature covers.
    #[must_use]
    pub fn pay_json(&self) -> &[u8] {
        &self.pay_json
    }

    /// The signature bytes.
    #[must_use]
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// The pay parsed for reading its members; never a source of bytes.
    #[must_use]
    pub fn pay(&self) -> &serde_json::Value {
        &self.pay
    }

    /// The coz in its wire form `{"pay": ..., "sig": "..."}`, the pay as
    /// received.
    #[must_use]
    pub fn wire(&self) -> &serde_json::value::RawValue {
        &self.wire
    }
}

impl serde::Serialize for SignedCoz {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.wire.serialize(serializer)
    }
}

/// Parse `pay_json` as JSON, refusing a repeated member name at any depth
/// (the Coz README: "duplicate fields must result in an error"). A reader
/// that keeps the last of two `typ` members would run a different coz than
/// one that keeps the first, under the one signature.
///
/// # Errors
///
/// - `MalformedPayload`: `pay_json` is not a JSON object
/// - `DuplicatePayMember`: an object repeats a member name
pub fn parse_pay(pay_json: &[u8]) -> Result<serde_json::Value> {
    let pay: serde_json::Value =
        serde_json::from_slice(pay_json).map_err(|_| Error::MalformedPayload)?;
    // The text parsed as JSON, so a failure of coz's scan is a repeated
    // name, or an input that is no object (which no pay is).
    match coz::check_unique_members(pay_json) {
        Ok(()) => Ok(pay),
        Err(coz::Error::DuplicateMember(_)) => Err(Error::DuplicatePayMember),
        Err(_) => Err(Error::MalformedPayload),
    }
}

impl CozHeader {
    /// Parse `typ`/`tmb`/`now` from a coz's `pay` JSON value, without
    /// requiring the signer's [`Key`] or any other prerequisite
    /// [`verify_coz`] needs.
    ///
    /// Reuses [`coz::Pay`]'s own `Deserialize` impl (the same one
    /// [`ParsedCoz::from_pay`]'s caller feeds), so the accepted shape
    /// matches the rest of this crate exactly -- this is a narrower
    /// read of the same structure, not a second parser.
    ///
    /// # Errors
    ///
    /// Returns `Error::MalformedPayload` if `pay` does not deserialize as
    /// a [`coz::Pay`], or if `typ`, `tmb`, or `now` is missing. There is
    /// no default for a missing field: at the trust boundary this exists
    /// for, a caller must not mistake "absent" for "empty" or "zero".
    pub fn parse(pay: &serde_json::Value) -> Result<Self> {
        let pay: Pay = serde_json::from_value(pay.clone()).map_err(|_| Error::MalformedPayload)?;
        Ok(Self {
            typ: pay.typ.ok_or(Error::MalformedPayload)?,
            tmb: pay.tmb.ok_or(Error::MalformedPayload)?,
            now: pay.now.ok_or(Error::MalformedPayload)?,
        })
    }
}

// ============================================================================
// Verified ParsedCoz
// ============================================================================

/// A coz that has been cryptographically verified.
///
/// This type can only be constructed through [`verify`] or the unsafe
/// [`VerifiedCoz::from_transaction_unsafe`], ensuring that
/// `Principal::apply_verified` can never receive an unverified coz.
#[derive(Debug, Clone)]
pub struct VerifiedCoz {
    /// The verified coz (private - cannot be constructed directly).
    cz: ParsedCoz,
    /// New key for add/replace operations.
    new_key: Option<Key>,
}

impl VerifiedCoz {
    /// Get a reference to the underlying coz.
    pub fn coz(&self) -> &ParsedCoz {
        &self.cz
    }

    /// Get the new key if present (for add/replace operations).
    pub fn new_key(&self) -> Option<&Key> {
        self.new_key.as_ref()
    }

    /// Create a VerifiedCoz without signature verification.
    ///
    /// # Safety
    ///
    /// This method bypasses signature verification and should ONLY be used
    /// for testing. Production code should use [`verify_coz`].
    #[cfg(test)]
    pub(crate) fn from_transaction_unsafe(cz: ParsedCoz, new_key: Option<Key>) -> Self {
        Self { cz, new_key }
    }
}

impl std::ops::Deref for VerifiedCoz {
    type Target = ParsedCoz;

    fn deref(&self) -> &Self::Target {
        &self.cz
    }
}

/// Compute a coz's `czd` (canonical hash + digest) from its payload,
/// signature, and signing algorithm.
///
/// Wraps `coz::canonical_hash_for_alg` + `coz::czd_for_alg` — the two-step
/// computation every trust-boundary call site needs — into a single call.
/// Returns `None` for an unrecognized algorithm, matching the underlying
/// primitives' own idiom.
pub fn compute_czd(pay_json: &[u8], sig: &[u8], alg: &str) -> Option<Czd> {
    let cad = compute_cad(pay_json, alg)?;
    coz::czd_for_alg(&cad, sig, alg)
}

/// Compute a pay's `cad` (canonical hash) under a signing algorithm.
///
/// The one place a cad is computed from payload bytes; [`compute_czd`]
/// calls it, so the two cannot disagree. Canonicalization strips
/// whitespace and keeps field order (a signature covers that order), so
/// the result is invariant to whitespace only. Returns `None` for an
/// unrecognized algorithm.
pub fn compute_cad(pay_json: &[u8], alg: &str) -> Option<coz::Cad> {
    coz::canonical_hash_for_alg(pay_json, alg, None)
}

/// The one signature check, and the only caller of `coz::verify_json`:
/// `pay_json` names `key` (`pay.alg` is its algorithm, `pay.tmb` its
/// thumbprint) and `sig` verifies over it. Returns the `czd` of
/// (`pay_json`, `sig`) computed under the key's algorithm.
///
/// It reads no other field, so cozies that are not chain cozies (data
/// actions, resync proofs, naked revokes, statements) use it directly;
/// [`verify_coz`] adds the typed chain coz on top.
///
/// # Errors
///
/// - `MalformedPayload`: `pay` is not a JSON object, has no `alg`, or its `tmb` is not base64url
/// - `DuplicatePayMember`: `pay` repeats a member name
/// - `AlgMismatch`: `pay.alg` differs from `key.alg`
/// - `UnknownKey`: `pay.tmb` is absent or differs from `key.tmb`
/// - `InvalidSignature`: the signature does not verify
/// - `UnsupportedAlgorithm`: no `czd` can be computed for the key's algorithm
pub fn verify_signed(pay_json: &[u8], sig: &[u8], key: &Key) -> Result<Czd> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    let pay = parse_pay(pay_json)?;
    // SPEC 2.3.1: `alg` is a required field, so its absence is a malformed
    // payload; a present `alg` naming another algorithm is a mismatch.
    if pay
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::MalformedPayload)?
        != key.alg()
    {
        return Err(Error::AlgMismatch);
    }
    let tmb = pay
        .get("tmb")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::UnknownKey)?;
    let tmb = Base64UrlUnpadded::decode_vec(tmb).map_err(|_| Error::MalformedPayload)?;
    if tmb != key.tmb().as_bytes() {
        return Err(Error::UnknownKey);
    }

    if coz::verify_json(pay_json, sig, key.alg(), key.pub_key()) != Some(true) {
        return Err(Error::InvalidSignature);
    }
    compute_czd(pay_json, sig, key.alg())
        .ok_or_else(|| Error::UnsupportedAlgorithm(key.alg().to_owned()))
}

/// Verify a coz signature and return a VerifiedCoz.
///
/// Uses coz-rs runtime verification with the key's algorithm. The signed
/// pay must name the verifying key (`pay.alg == key.alg`,
/// `pay.tmb == key.tmb`), and `czd` must equal the digest recomputed from
/// the signed bytes under the key's algorithm: the caller's value is
/// checked, never recorded on trust.
///
/// # Errors
///
/// - `MalformedPayload`: `pay` does not parse or has no `alg`
/// - `AlgMismatch`: `pay.alg` differs from `key.alg`
/// - `UnknownKey`: `pay.tmb` is absent or differs from `key.tmb`
/// - `InvalidSignature`: the signature does not verify
/// - `CzdMismatch`: `czd` is not the digest of (`pay`, `sig`)
pub fn verify_coz(
    pay_json: &[u8],
    sig: &[u8],
    key: &Key,
    czd: Czd,
    new_key: Option<Key>,
) -> Result<VerifiedCoz> {
    let pay: Pay = serde_json::from_slice(pay_json).map_err(|_| Error::MalformedPayload)?;
    let computed = verify_signed(pay_json, sig, key)?;
    if computed.as_bytes() != czd.as_bytes() {
        return Err(Error::CzdMismatch);
    }

    let raw = SignedCoz::new(pay_json, sig)?;

    // Derive hash algorithm from signing key's algorithm
    let hash_alg = key.hash_alg();

    // Create coz from parsed Pay
    let cz = ParsedCoz::from_pay(&pay, czd, hash_alg, raw)?;

    Ok(VerifiedCoz { cz, new_key })
}
