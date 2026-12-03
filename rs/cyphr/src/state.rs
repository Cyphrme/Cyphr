//! State computation and digest types.
//!
//! Implements SPEC §7 state calculation semantics.

// Only the test-support oracle `compute_pr` uses it at module level.
#[cfg(any(test, feature = "test-utils"))]
use std::collections::BTreeMap;

use coz::Czd;

use crate::multihash::MultihashDigest;

// ============================================================================
// State Digest Trait
// ============================================================================

/// Trait implemented by all state newtype wrappers to retrieve their MultihashDigest.
pub trait StateDigest {
    /// Retrieve the multihash digest.
    fn as_multihash(&self) -> &MultihashDigest;

    /// Get the digest for a specific algorithm variant.
    fn get(&self, alg: HashAlg) -> Option<&[u8]> {
        self.as_multihash().get(alg)
    }
}

// ============================================================================
// State newtypes
// ============================================================================

/// Key State (KS) - SPEC §7.2
///
/// Digest of active key thumbprints.
/// Single key with no nonce: KS = tmb (implicit promotion).
///
/// Now holds a [`MultihashDigest`] with one variant per active hash algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyRoot(pub crate::multihash::MultihashDigest);

impl StateDigest for KeyRoot {
    fn as_multihash(&self) -> &crate::multihash::MultihashDigest {
        &self.0
    }
}

/// Auth State (AS) — SPEC §8.4
///
/// Authentication state: `AS = MR(KS, RS?)` or promoted if only KS.
///
/// Holds a [`MultihashDigest`] with one variant per active hash algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthRoot(pub MultihashDigest);

impl StateDigest for AuthRoot {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

/// State Root (SR) — SPEC §3.7.2
///
/// Principal state tree root: `SR = MR(AR, DR?, embedding?)`.
/// SR excludes commit information (CR is a sibling of SR in PR, not a child).
/// If DR is None and no embedding, SR = AR (implicit promotion).
///
/// Holds a [`MultihashDigest`] with one variant per active hash algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateRoot(pub MultihashDigest);

impl StateDigest for StateRoot {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

/// Data State (DS) - SPEC §7.4
///
/// State of user actions (Level 4+).
///
/// Holds a [`MultihashDigest`] with one variant per active hash algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataRoot(pub MultihashDigest);

impl StateDigest for DataRoot {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

/// Principal Root (PR) — SPEC §3.7.1
///
/// Current top-level state: `PR = MR(SR, CR?)`.
/// When no CR exists (Levels 1-3), PR = SR (implicit promotion).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrincipalRoot(pub MultihashDigest);

impl StateDigest for PrincipalRoot {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

/// Principal Genesis (PG) - SPEC §3.7.1
///
/// The first PR ever computed. Permanent, never changes.
///
/// The digest is private, so no caller outside this crate can hold a
/// genesis with no variants: each constructor refuses one, and `Display`
/// never prints an empty string. Neither of these builds one:
///
/// ```compile_fail,E0423
/// use cyphr::{MultihashDigest, PrincipalGenesis};
/// let _ = PrincipalGenesis(MultihashDigest::default());
/// ```
///
/// ```compile_fail,E0616
/// use cyphr::{PrincipalGenesis, state::HashAlg};
/// let pg = PrincipalGenesis::from_digest(HashAlg::Sha256, vec![0u8; 32]).unwrap();
/// let _ = &pg.0;
/// ```
///
/// # Equality
///
/// A principal id is its canonical spelling, the single `ALG:digest` that
/// `Display` prints: the first variant in the digest's own order, which is
/// the algorithm `active_algs` names. `Eq`, `Hash` and `Ord` are defined on
/// that spelling alone, so a genesis holding several variants equals the id
/// parsed from its own printed form, hashes the same, and sorts with it.
/// Whether two ids name one principal by a shared hash variant is a
/// question about roots, [`MultihashDigest::matches`], which is not an
/// equivalence and so is not `Eq`.
#[derive(Debug, Clone)]
pub struct PrincipalGenesis(MultihashDigest);

impl PrincipalGenesis {
    /// The canonical variant: what `Display` prints and equality compares.
    /// A genesis is never empty (every constructor refuses it).
    fn canonical(&self) -> Option<(&HashAlg, &[u8])> {
        self.0.variants().iter().next().map(|(alg, d)| (alg, &**d))
    }
}

impl PrincipalGenesis {
    /// Whether `claimed`, a labelled id, is one of this genesis's variants:
    /// its label and digest are the label and digest of a variant held here,
    /// with no width matching. SPEC 12.1 treats every hash variant of a
    /// genesis as equivalent, so a claim made by any of them names this
    /// genesis. This is a relation between an id and a genesis, used where
    /// a claim is judged; it is not `Eq`, which compares canonical
    /// spellings and keys maps.
    #[must_use]
    pub fn has_variant(&self, claimed: &PrincipalGenesis) -> bool {
        claimed
            .canonical()
            .is_some_and(|(alg, digest)| self.0.get(*alg) == Some(digest))
    }
}

impl PartialEq for PrincipalGenesis {
    fn eq(&self, other: &Self) -> bool {
        self.canonical() == other.canonical()
    }
}

impl Eq for PrincipalGenesis {}

impl std::hash::Hash for PrincipalGenesis {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.canonical().hash(state);
    }
}

impl PartialOrd for PrincipalGenesis {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrincipalGenesis {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical().cmp(&other.canonical())
    }
}

impl PrincipalGenesis {
    /// A PG from a digest `bytes` taken under `alg`, the hash that produced
    /// it. A genesis digest's width follows its genesis key's algorithm
    /// (an Ed25519 identity is 64 bytes, SHA-512), so the caller names the
    /// hash; the width alone would read a SHA-512 digest as something else.
    ///
    /// # Errors
    ///
    /// `DigestLengthMismatch` if `bytes` is not `alg`'s digest width —
    /// reachable from untrusted input such as a CLI-supplied identity.
    pub fn from_digest(alg: HashAlg, bytes: Vec<u8>) -> crate::error::Result<Self> {
        Ok(Self(MultihashDigest::from_single(alg, bytes)?))
    }

    /// A PG from a digest holding one variant per algorithm, as a
    /// principal with a mixed-algorithm keyset has.
    ///
    /// # Errors
    ///
    /// `EmptyMultihash` if `digest` has no variants.
    pub fn from_multihash(digest: MultihashDigest) -> crate::error::Result<Self> {
        if digest.is_empty() {
            return Err(crate::error::Error::EmptyMultihash);
        }
        Ok(Self(digest))
    }

    /// Create PG from the initial PR (at genesis).
    ///
    /// # Errors
    ///
    /// `EmptyMultihash` if `pr` has no variants.
    pub fn from_initial(pr: &PrincipalRoot) -> crate::error::Result<Self> {
        Self::from_multihash(pr.0.clone())
    }
}

impl serde::Serialize for PrincipalGenesis {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for PrincipalGenesis {
    /// The labelled spelling only, parsed by [`FromStr`](std::str::FromStr):
    /// every edge that deserializes an id refuses a bare one the same way.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for PrincipalGenesis {
    type Err = crate::error::Error;

    /// The one parser of a principal id: the labelled spelling
    /// `ALG:digest`, one variant. A string with no `:` is refused before
    /// any decoding, because core cannot know which algorithm a bare
    /// digest came from; every other failure is [`TaggedDigest`]'s.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.contains(':') {
            return Err(crate::error::Error::MalformedDigest(
                "unlabelled principal id: expected ALG:digest, for example SHA-256:<base64url>",
            ));
        }
        let tagged: TaggedDigest = s.parse()?;
        Self::from_digest(tagged.alg(), tagged.as_bytes().to_vec())
    }
}

impl std::fmt::Display for PrincipalGenesis {
    /// The one canonical spelling: a single `ALG:digest`. A value holding
    /// several variants prints the first in the digest's own order, so the
    /// spelling is deterministic; equality across spellings is
    /// [`MultihashDigest::matches`], not string comparison.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        // The first variant in the digest's own order, the order
        // `active_algs` names an id's algorithm by, so a printed id is the
        // id the engine keys the principal under.
        match self.0.variants().iter().next() {
            Some((alg, digest)) => {
                write!(f, "{alg}:{}", Base64UrlUnpadded::encode_string(digest))
            },
            None => Ok(()),
        }
    }
}

impl StateDigest for PrincipalGenesis {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

// ============================================================================
// The algorithm table
// ============================================================================

// Coz owns the algorithms: a signing algorithm's name and hash
// (`coz::Alg`), a hash algorithm's name (`HashAlg`'s `Display`), digest
// size and hashing. Cyphr adds only which hash algorithms it supports and
// their EML ids (`crate::commit_root::hash_alg_to_u64`); everything else
// is looked up here rather than re-tabulated.
pub use coz::HashAlg;

/// Every hash algorithm Cyphr supports, keyed by its Coz name (e.g.
/// `SHA-256`) through [`hash_alg_named`]. `hash_alg_to_u64` matches
/// exhaustively on `HashAlg`, so an algorithm Coz adds fails to compile
/// there until it is given an EML id and a row here.
pub const HASH_ALGS: [HashAlg; 3] = [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512];

/// The supported hash algorithm whose Coz name is `name` (e.g. `SHA-256`).
///
/// # Errors
///
/// `UnsupportedAlgorithm` if no supported hash algorithm has that name.
pub fn hash_alg_named(name: &str) -> crate::error::Result<HashAlg> {
    HASH_ALGS
        .into_iter()
        .find(|alg| alg.to_string() == name)
        .ok_or_else(|| crate::error::Error::UnsupportedAlgorithm(name.to_string()))
}

// ============================================================================
// Tagged Digest (algorithm-prefixed digest with parse-time validation)
// ============================================================================

/// A cryptographic digest with explicit algorithm tag.
///
/// Format: `<alg>:<digest>` (e.g., `SHA-256:U5XUZots-WmQ...`)
///
/// Validated during parsing - invalid algorithm/length combinations fail early.
/// This implements "Parse, Don't Validate" - once constructed, the digest is
/// guaranteed to have the correct length for its algorithm.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct TaggedDigest {
    alg: HashAlg,
    digest: Vec<u8>,
}

impl TaggedDigest {
    /// Construct a tagged digest from an algorithm and raw digest bytes.
    ///
    /// # Errors
    ///
    /// Returns `DigestLengthMismatch` if `digest`'s length doesn't match
    /// `alg`'s expected output size.
    pub fn new(alg: HashAlg, digest: Vec<u8>) -> crate::error::Result<Self> {
        let expected = Self::expected_len(alg);
        if digest.len() != expected {
            return Err(crate::error::Error::DigestLengthMismatch {
                alg,
                expected,
                actual: digest.len(),
            });
        }
        Ok(Self { alg, digest })
    }

    /// Returns the hash algorithm of this digest.
    #[must_use]
    pub fn alg(&self) -> HashAlg {
        self.alg
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.digest
    }

    /// Returns the expected digest length in bytes for a given algorithm.
    #[must_use]
    pub const fn expected_len(alg: HashAlg) -> usize {
        alg.digest_size()
    }
}

impl std::str::FromStr for TaggedDigest {
    type Err = crate::error::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (alg_str, digest_b64) =
            s.split_once(':')
                .ok_or(crate::error::Error::MalformedDigest(
                    "missing ':' separator",
                ))?;

        let alg = hash_alg_named(alg_str)?;

        // Decode base64 into a buffer sized for the expected algorithm output
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        let expected = Self::expected_len(alg);

        // Allocate buffer for max possible digest (SHA-512 = 64 bytes)
        let mut buf = [0u8; 64];
        let decoded = Base64UrlUnpadded::decode(digest_b64, &mut buf)
            .map_err(|_| crate::error::Error::MalformedDigest("invalid base64"))?;

        // Validate length matches algorithm
        if decoded.len() != expected {
            return Err(crate::error::Error::DigestLengthMismatch {
                alg,
                expected,
                actual: decoded.len(),
            });
        }

        Ok(Self {
            alg,
            digest: decoded.to_vec(),
        })
    }
}

impl std::fmt::Display for TaggedDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        write!(
            f,
            "{}:{}",
            self.alg,
            Base64UrlUnpadded::encode_string(&self.digest)
        )
    }
}

impl serde::Serialize for TaggedDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for TaggedDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The hash algorithm of the signing algorithm named `alg` (e.g. `ES256`),
/// by Coz's algorithm table.
///
/// # Errors
///
/// Returns `UnknownAlg` if the client's signing algorithm is not one this
/// implementation recognizes or supports — a client-facing protocol
/// question, distinct from `UnsupportedAlgorithm`'s internal algorithm-ID
/// bookkeeping.
pub fn hash_alg_from_str(alg: &str) -> crate::error::Result<HashAlg> {
    coz::Alg::from_str(alg)
        .map(coz::Alg::hash_alg)
        .ok_or(crate::error::Error::UnknownAlg)
}

/// Derive the set of hash algorithms from a keyset (SPEC §14).
///
/// For each active key, its algorithm's hash algorithm, deduplicated and
/// sorted for deterministic ordering. A [`crate::Key`] holds only a
/// supported algorithm, so no key is dropped for an unknown one.
///
/// # Example
///
/// ```ignore
/// use cyphr::state::derive_hash_algs;
/// // ES256 key -> [Sha256]
/// // ES256 + ES384 keys -> [Sha256, Sha384]
/// ```
pub fn derive_hash_algs(keys: &[&crate::Key]) -> Vec<HashAlg> {
    use std::collections::BTreeSet;

    let algs: BTreeSet<HashAlg> = keys
        .iter()
        .filter(|k| k.is_active())
        .map(|k| k.hash_alg())
        .collect();

    algs.into_iter().collect()
}

// ============================================================================
// Core state computation algorithm (SPEC §7.1)
// ============================================================================

/// Compute `H(sort(components...))` returning raw bytes.
///
/// Same as [`hash_sorted_concat`] but returns raw bytes for MultihashDigest construction.
pub(crate) fn hash_sorted_concat_bytes(alg: HashAlg, components: &[&[u8]]) -> Vec<u8> {
    #[cfg(any(test, feature = "test-utils"))]
    crate::probe::hashed();
    // Sort lexicographically
    let mut sorted: Vec<&[u8]> = components.to_vec();
    sorted.sort();

    let mut concat = Vec::new();
    for c in sorted {
        concat.extend_from_slice(c);
    }
    alg.hash_bytes(&concat)
}

/// Compute `H(components...)` in array order (no sort).
///
/// Used where the order is defined, not sorted (SPEC §3.7): CommitID, where
/// coz order is significant (SPEC §8.5), and the Arrow (SPEC §4.2).
pub(crate) fn hash_concat_bytes(alg: HashAlg, components: &[&[u8]]) -> Vec<u8> {
    #[cfg(any(test, feature = "test-utils"))]
    crate::probe::hashed();
    let mut concat = Vec::new();
    for c in components {
        concat.extend_from_slice(c);
    }
    alg.hash_bytes(&concat)
}

/// Hash raw bytes using the specified algorithm (SPEC §14.2 conversion).
///
/// Used when converting a czd from one algorithm to another.
pub(crate) fn hash_bytes(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    #[cfg(any(test, feature = "test-utils"))]
    crate::probe::hashed();
    alg.hash_bytes(data)
}

/// A czd tagged with its source hash algorithm.
///
/// Used for cross-algorithm state computation where czds from different
/// signing algorithms need to be converted to a common hash algorithm.
#[derive(Debug, Clone)]
pub struct TaggedCzd<'a> {
    /// The raw czd bytes.
    pub czd: &'a Czd,
    /// Hash algorithm that produced this czd (from signing key).
    pub alg: HashAlg,
}

impl<'a> TaggedCzd<'a> {
    /// Create a new tagged czd.
    pub fn new(czd: &'a Czd, alg: HashAlg) -> Self {
        Self { czd, alg }
    }

    /// Convert this czd to target algorithm.
    ///
    /// If source and target algorithms match, returns the raw bytes.
    /// Otherwise, re-hashes the czd bytes with the target algorithm.
    pub fn convert_to(&self, target: HashAlg) -> Vec<u8> {
        crate::state_trees::leaf_digest(self.czd.as_bytes(), self.alg, target)
    }
}

// ============================================================================
// State computation functions
// ============================================================================

/// Compute Principal Root — SPEC §3.7.1.
///
/// `PR = MR(SR, CR?)` — top-level state.
/// If CR is None (Levels 1-3), PR = SR (implicit promotion).
///
/// This is an independent oracle over the same formula the Principal Tree
/// (see [`crate::state_trees`]; cell 0 = SR, cell 1 = CR) computes: positional
/// (never lexically sorted) concatenation, matching the tree's fixed cell
/// order, so the two independently-written implementations can be
/// cross-checked against each other (see `cyphr-storage/tests/e2e.rs`'s
/// multihash-coherence recomputation). `Principal`'s actual PR is read from
/// the trees, never produced by this function.
///
/// # Errors
///
/// Returns `EmptyMultihash` if the StateRoot contains no variants.
#[cfg(any(test, feature = "test-utils"))]
pub fn compute_pr(
    state_root: &StateRoot,
    cr: Option<&crate::commit_root::CommitRoot>,
    algs: &[HashAlg],
) -> crate::error::Result<PrincipalRoot> {
    // Implicit promotion: only SR, no CR
    let Some(cr) = cr else {
        return Ok(PrincipalRoot(state_root.0.clone()));
    };

    // Compute hash for each algorithm variant: H(SR || CR), array order (no
    // sort) — matches the tree's fixed cell order (SR at cell 0, CR at cell 1).
    let mut variants = BTreeMap::new();
    for &alg in algs {
        let sr_bytes = state_root.0.get_or_err(alg)?;
        let cr_bytes = cr.0.get_or_err(alg)?;
        let digest = hash_concat_bytes(alg, &[sr_bytes, cr_bytes]);
        variants.insert(alg, digest.into_boxed_slice());
    }

    Ok(PrincipalRoot(MultihashDigest::new(variants)?))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// F46 regression: a digest of the wrong width for its algorithm is
    /// refused with `DigestLengthMismatch`, not a panic; a 64-byte SHA-512
    /// genesis is read as SHA-512. A unit test because the CLI reaches
    /// this constructor only after it has picked the algorithm itself.
    #[test]
    fn principal_genesis_from_digest_follows_its_algorithm() {
        let result = PrincipalGenesis::from_digest(HashAlg::Sha256, vec![0xAA; 31]);
        assert!(matches!(
            result,
            Err(crate::error::Error::DigestLengthMismatch {
                alg: HashAlg::Sha256,
                expected: 32,
                actual: 31,
            })
        ));
        let pg = PrincipalGenesis::from_digest(HashAlg::Sha512, vec![0xAA; 64]).unwrap();
        assert_eq!(pg.0.algorithms().collect::<Vec<_>>(), [HashAlg::Sha512]);
    }

    // ========================================================================
    // TaggedDigest tests
    // ========================================================================

    #[test]
    fn tagged_digest_missing_separator() {
        let input = "SHA-256U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";
        let result: Result<super::TaggedDigest, _> = input.parse();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, crate::error::Error::MalformedDigest(_)),
            "expected MalformedDigest, got {:?}",
            err
        );
    }

    #[test]
    fn tagged_digest_unknown_algorithm() {
        let input = "SHA-999:U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";
        let result: Result<super::TaggedDigest, _> = input.parse();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, crate::error::Error::UnsupportedAlgorithm(_)),
            "expected UnsupportedAlgorithm, got {:?}",
            err
        );
    }

    #[test]
    fn tagged_digest_length_mismatch() {
        // SHA-256 expects 32 bytes, but this is only 16 bytes
        // 16 bytes = 22 chars base64url (AAAAAAAAAAAAAAAAAAAAAA)
        let input = "SHA-256:AAAAAAAAAAAAAAAAAAAAAA";
        let result: Result<super::TaggedDigest, _> = input.parse();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Error::DigestLengthMismatch {
                    alg: super::HashAlg::Sha256,
                    expected: 32,
                    actual: 16,
                }
            ),
            "expected DigestLengthMismatch, got {:?}",
            err
        );
    }
}
