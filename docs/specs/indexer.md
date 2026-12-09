# SPEC: Query Index

<!--
  SPEC document — abstract API requirements for the Indexer layer.
  Source: storage-engine.md (original), a 2026-05-28 storage-object-model
  design sketch (no longer in the repository)
  Authority: SPEC.md (Zamicol and nrdxp)

  This document specifies the backend-agnostic contract for the query
  index. Implementation-specific details (Fjall key layouts, etc.) belong in
  their respective implementation specs.

  The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
  "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
  document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when,
  and only when, they appear in all capitals, as shown here.
-->

## Domain

**Problem Domain:** Secondary-index lookups over Cyphr commits, transactions, and
public keys. Accelerates queries that the content-addressed BlobStore cannot
serve efficiently: tip lookups, commit chain traversal, digest resolution,
key metadata retrieval.

**Role in Architecture:** Layer 1 — a secondary projection of the BlobStore.
The index is always rebuildable by scanning blobs and re-parsing. The index
MUST NOT be the source of truth for any data derivable from blob content.

**Trust Model:** The index is a conventional database. It does not provide
authenticated query results or completeness proofs. Trustless verification
of query results relies on chain replay — the `pre`-linked EML chain has
no gaps, so fetching the patch and filtering locally is trustless by
construction. The index provides _performance_; the chain provides _trust_.

The design rationale and the evaluated alternatives (sorted index tables,
MSTs, distributed authenticated primitives — all rejected) are captured in
the "Decision: ACCEPTED — Conventional Index with Chain Replay Verification"
design record.

**Cross-references:**
[`storage-engine.md`](storage-engine.md) (engine coordination),
[`blob-store.md`](blob-store.md) (content store),
`cyphr-index-fjall` (Fjall implementation; no dedicated implementation-level
spec doc yet — see `rs/cyphr-index-fjall/src/lib.rs`).

## Type Declarations

```
TYPE TaggedDigest    = (HashAlg, ProtocolDigest)   -- "alg:base64url" pair
TYPE MultihashId     = Map<HashAlg, ProtocolDigest> -- One variant per active algorithm
TYPE Blake3Hash      = Opaque[32]                  -- Storage-level content address

-- Per-Coz metadata for the canonical event log
TYPE IndexableCoz = {
    blob_hash:    Blake3Hash,   -- BLAKE3 hash of the coz blob
    czd:          String,       -- Tagged protocol digest (primary czd variant)
    typ:          String,       -- Action type (e.g., "cyphr.me/cyphr/key/create")
    tmb:          String,       -- Signer thumbprint
    alg:          String,       -- Algorithm
    now:          i64,          -- Timestamp (Unix seconds)
    payload:      Option<String> -- Raw JSON pay object (for unstructured data queries)
}

-- Index-Level Types (serialized representations, not live protocol objects)
-- Ids are `PrincipalGenesis` values (a tagged digest, `ALG:<b64ut>`).
TYPE IndexableCommit = {
    principal_id:      PrincipalGenesis,
    commit_ids:        [TaggedDigest], -- Commit ID variants; first is primary, at least one
    sequence:          u64,            -- 0-indexed within principal
    pre:               Option<String>, -- Prior PR (None for genesis)
    prs:               [TaggedDigest], -- Principal Root variants (post-commit), at least one
    srs:               [TaggedDigest], -- State Root variants (post-commit)
    ars:               [TaggedDigest], -- Auth Root variants (post-commit)
    crs:               [TaggedDigest], -- Commit Root variants; empty at genesis only
    blob_hashes:       [Blake3Hash],   -- BLAKE3 hashes of coz blobs in this commit
    cozies:            [IndexableCoz], -- Per-coz metadata for the event log
    timestamp:         i64,            -- From the commit transaction's `now` field
    keys:              [PublicKeyInfo],
    pg:                [PrincipalGenesis], -- Set only on the PG-establishing commit
    manifest:          Option<Blake3Hash>  -- The manifest blob recording this commit
}

TYPE TipState = {
    principal_id:  PrincipalGenesis,
    pr:            String,           -- Current Principal Root
    sr:            Option<String>,   -- Current State Root (None: Dead, no data)
    ar:            Option<String>,   -- Current Auth Root (None: Dead, no keys)
    cr:            String,           -- Current Commit Root ("" before the first EML commit)
    commit_id:     String,           -- Most recent Commit ID
    commit_count:  u64,
    last_updated:  i64
}

TYPE CommitRef = {
    commit_id:   String,
    sequence:    u64,
    pre:         Option<String>,   -- Prior PR (chain link)
    pr:          String,           -- Principal Root after this commit
    sr:          Option<String>,   -- State Root after this commit
    ar:          Option<String>,   -- Auth Root after this commit
    cr:          String,           -- Commit Root after this commit ("" if none yet)
    blob_hashes: [Blake3Hash],
    manifest:    Option<Blake3Hash>
}

TYPE EntityRef = {
    digest:         String,
    blob_hash:      Blake3Hash,
    entity_type:    EntityType,
    sequence:       Option<u64>,             -- Position the digest was produced at
    principal_id:   Option<PrincipalGenesis>, -- Locator hint only; never authorization
    principal_root: bool                     -- Whether the digest is a Principal Root variant
}

TYPE EntityType       = COMMIT | TRANSACTION | ACTION
TYPE PrincipalSummary = { principal_id, pr, commit_count, created, last_updated }

-- Fork-state rows. Each is a cache of a record in the blob store (I1):
-- a rebuild clears and refills it.
TYPE BranchRow = {            -- a rival commit held beside a principal's chain
    sequence: u64,  id: TaggedDigest,  pre: Option<TaggedDigest>,
    pr: TaggedDigest,  signed: [Thumbprint],  signer: Thumbprint,
    seen: i64,  blobs: [Blake3Hash],  manifest: Blake3Hash
}
TYPE ResyncRow = { pr: TaggedDigest, record: Blake3Hash }
TYPE PinRow    = { pg: Option<PrincipalGenesis>, seq: u64, record: Blake3Hash }
TYPE PositionRow = {
    seq: u64,  height: u64,  tip: [TaggedDigest],
    latest_now: i64,  record: Blake3Hash
}
TYPE Death     = (Cutoff, Blake3Hash)  -- a key's cutoff and the record proving it

-- NOTE: `public_key` bytes are sourced from the unsigned `keys` auxiliary
-- field of the commit wire format, NOT from chain-committed state. Only
-- `thumbprint` is in KT.
TYPE PublicKeyInfo  = { thumbprint, algorithm, public_key }

```

## Constraints

### Secondary Nature

**[index-secondary]**: The Indexer MUST be a secondary projection of the
BlobStore — always rebuildable by scanning blobs and re-parsing. The Indexer
MUST NOT be the source of truth for any data that can be derived from blob
content.

**[index-idempotent]**: `index_commit()` MUST be idempotent. Re-indexing a
commit that is already indexed (identified by `commit_id`) MUST be a no-op
and MUST NOT produce an error.

### Digest Resolution

**[digest-index-completeness]**: When indexing a commit, the Indexer MUST
store digest mappings for ALL MHMR variants of each state identifier (PR,
SR, AR, KR, CR, TR). The Indexer MUST NOT store only a single algorithm
variant. Each variant MUST resolve to the same underlying entity. This
enables O(1) lookup by any algorithm variant, supporting the multihash
nature of the protocol (per `state-tree.md` [mhmr-equivalence]).

**[alg-set-storage-transition]**: When the active algorithm set changes at
a commit boundary (key added or removed), the MHMR variants stored in the
digest index for that commit MUST reflect the **post-mutation** algorithm
set. The Indexer MUST NOT store variants for deactivated algorithms on new
commits, and MUST begin storing variants for newly activated algorithms.

### Data Action Indexing

**[per-action-indexing]**: The digest index SHOULD include per-action entries
mapping each data action's `czd` (as a `TaggedDigest`) to its blob, in
addition to the aggregate DR at each commit. Actions are the atomic unit
of data in Cyphr — individually signed and individually verifiable.

### Query Scoping

Most Indexer trait methods are naturally scoped to a single principal
(get_tip, get_commit_chain, etc.) as a consequence of the protocol's
per-principal state model. However, the underlying index schema MUST NOT
preclude cross-principal queries. At minimum, operators need to query
across all principals for database management and observability (e.g.,
"show recent activity," "find all key revocations").

The retired `cyphr-index-sqlite` backend achieved this by indexing universal
Coz metadata (`typ`, `tmb`, `now`, `alg`, `czd`) in a single `cozies` table
though no
`Indexer` trait method ever exposed a query over it. `cyphr-index-fjall`
does not currently maintain per-coz metadata at all — its own source
documents this as deliberate, since no live trait method reads it. This
constraint's schema-level requirement is presently unenforced by either
production backend's actual exposed surface; it constrains schema design
if/when a cross-principal query method is added to the trait.

### Tip Consistency

**[no-stale-tip]**: The TipState returned by `get_tip()` MUST reflect the
most recently indexed commit for that principal. A TipState that lags behind
the indexed commit chain is a consistency violation.

### Async

**[async-index]**: The `Indexer` trait MUST expose an asynchronous API using
RPITIT (`impl Future<Output = ...> + Send`). See `blob-store.md`
[async-storage] for the rationale and the RPITIT note explaining why
`impl Future + Send` is used instead of `async fn`.

**[runtime-agnostic-index]**: The `Indexer` trait MUST NOT depend on any
specific async runtime in its signature. See `blob-store.md`
[runtime-agnostic]. Runtime-specific types (e.g., `cyphr-index-fjall`'s use
of `tokio::task::spawn_blocking` to bridge Fjall's synchronous API) belong
in implementation crates.

### Thread Safety

**[send-sync-index]**: The `Indexer` trait MUST require `Send + Sync`.

## Trait Signature

The surface is two traits, split so that reading is unrestricted and writing
is reachable only from the engine's derivation path (see
[no-external-index-write]). Every future below is
`impl Future<Output = Result<_, IndexerError>> + Send`; it is elided to `Fut<T>`
here. Ids are `&PrincipalGenesis`, not `&str`.

```rust
pub trait Indexer: Send + Sync {
    // Chain and tip. A PG hash variant resolves to the one stored principal.
    fn get_tip(&self, principal_id: &PrincipalGenesis) -> Fut<Option<TipState>>;
    fn is_pg_established(&self, principal_id: &PrincipalGenesis) -> Fut<bool>;
    fn get_commit_chain(&self, principal_id: &PrincipalGenesis,
                        from: Option<u64>, to: Option<u64>) -> Fut<Vec<CommitRef>>;
    fn principals_after(&self, cursor: Option<&PrincipalGenesis>,
                        limit: usize) -> Fut<Vec<PrincipalSummary>>;

    // Digests and blobs.
    fn resolve_digest(&self, digest: &TaggedDigest) -> Fut<Option<EntityRef>>;
    fn resolve_digest_holders(&self, digest: &TaggedDigest) -> Fut<Vec<EntityRef>>; // default
    fn is_blob_indexed(&self, hash: &Blake3Hash) -> Fut<bool>;

    // Keys.
    fn is_key_held(&self, thumbprint: &str) -> Fut<bool>;
    fn key_holders(&self, thumbprint: &str) -> Fut<Vec<PrincipalGenesis>>;

    // Fork state.
    fn branches(&self, principal_id: &PrincipalGenesis) -> Fut<Vec<BranchRow>>;
    fn branch_count(&self, principal_id: &PrincipalGenesis) -> Fut<usize>;
    fn cutoff(&self, thumbprint: &coz::Thumbprint) -> Fut<Option<Death>>;
    fn death_count(&self) -> Fut<u64>;
    fn resyncs(&self, principal_id: &PrincipalGenesis) -> Fut<Vec<ResyncRow>>;
    fn actions(&self, principal_id: &PrincipalGenesis) -> Fut<Vec<Blake3Hash>>;
    fn action_count(&self, principal_id: &PrincipalGenesis) -> Fut<u64>; // default
    fn pin_of(&self, url: &str) -> Fut<Option<PinRow>>;
    fn position_of(&self, principal_id: &PrincipalGenesis) -> Fut<Option<PositionRow>>;
}

pub trait IndexerWrite: Send + Sync {
    // Every method also takes `token: &DeriveToken`, elided below.
    fn check_commit(&self, commit: &IndexableCommit) -> Fut<()>;   // dry run; writes nothing
    fn index_commit(&self, commit: &IndexableCommit) -> Fut<()>;
    fn replace_chain_from(&self, principal_id: &PrincipalGenesis, sequence: u64,
                          commits: &[IndexableCommit]) -> Fut<()>;
    fn clear(&self) -> Fut<()>;
    fn set_quarantined(&self, manifests: &[(Blake3Hash, String)]) -> Fut<()>;
    fn quarantined(&self) -> Fut<Vec<(Blake3Hash, String)>>;
    fn keep_branch(&self, principal_id: &PrincipalGenesis, row: &BranchRow) -> Fut<()>;
    fn drop_branch(&self, principal_id: &PrincipalGenesis,
                   commit_id: &TaggedDigest) -> Fut<()>;
    fn note_death(&self, thumbprint: &coz::Thumbprint, cutoff: Cutoff,
                  record: Blake3Hash) -> Fut<()>;
    fn keep_resync(&self, principal_id: &PrincipalGenesis, row: &ResyncRow) -> Fut<()>;
    fn keep_action(&self, principal_id: &PrincipalGenesis, manifest: &Blake3Hash) -> Fut<()>;
    fn keep_pin(&self, url: &str, row: &PinRow) -> Fut<()>;
    fn keep_position(&self, principal_id: &PrincipalGenesis, row: &PositionRow) -> Fut<()>;
}
```

**[no-external-index-write]**: Every `IndexerWrite` method MUST take a
`DeriveToken`, a type `cyphr-storage` alone can construct in production.
Outside that crate a token can be built only behind the
`conformance-tests` feature (`DeriveToken::for_conformance_tests`), which
test builds enable. In production only the storage engine writes the index;
a crate that holds an index handle can read it but cannot write it.

**[fork-state-derived]**: The fork-state tables (`branches`, `cutoff`,
`resyncs`, `actions`, `pin_of`, `position_of`) are caches of records in the
BlobStore. `clear` MUST empty them, and a rebuild MUST refill them from the
blobs alone. The quarantine set is the one exception: `clear` keeps it,
because only a replaying rebuild rewrites it.

**[earliest-cutoff-stands]**: `note_death` MUST keep the earliest cutoff for a
key, and between equal cutoffs the record with the smaller hash, so the
stored answer does not depend on the order deaths were noted in.

## Forbidden States

**[no-orphaned-index]**: A commit MUST NOT appear in the Indexer without all
of its referenced blobs present in the BlobStore. An indexed commit with
missing blobs is a consistency violation. The engine's write path (store
blobs before indexing) prevents this under normal operation; recovery
re-indexing repairs it.

## Behavioral Properties

**[recovery-reindex]**: After any failure during the persist phase, the
system MUST be recoverable by re-indexing. Re-indexing scans the BlobStore,
parses each blob, and reconstructs the Indexer state. This process MUST
produce an index identical to one built from a clean sequential ingest of
the same commits.

- **Type**: Liveness

**[recovery-convergence]**: Re-indexing from the BlobStore MUST converge to
a consistent state in finite time. Given a finite set of blobs, the recovery
process MUST terminate and MUST produce a complete, correct index.

- **Type**: Liveness

**[read-after-write-index]**: After `index_commit()` returns successfully,
any subsequent `get_tip()`, `get_commit_chain()`, or `resolve_digest()` call
for the same principal MUST reflect the indexed commit's state.

- **Type**: Safety

**[monotonic-sequence]**: Commit sequence numbers within a principal MUST be
monotonically increasing. A commit with sequence `n` MUST NOT be indexed if
a commit with sequence `n` already exists for that principal (unless
idempotent re-indexing of the same commit).

- **Type**: Safety

**[commit-chain-integrity]**: The commit chain returned by
`get_commit_chain()` MUST be contiguous — no gaps in the sequence. If
commits 0..n are indexed, `get_commit_chain(principal, 0, n)` MUST return
exactly n+1 entries in monotonic order.

- **Type**: Safety

## Trustless Verification Model

The index does NOT provide authenticated query results. Trustless
verification uses chain replay:

| Query                   | Verification mechanism                                                         |
| :---------------------- | :----------------------------------------------------------------------------- |
| Tip for principal X     | `GET /tip` → chain replay from trust anchor, or cross-witness gossip (§13.7)   |
| All actions for X       | Fetch patch via `GET /patch`. Chain is `pre`-linked — no gaps. Filter locally. |
| All key/revoke for X    | Chain replay + filter. No action omissible without breaking `pre` chain.       |
| Does principal X exist? | Index lookup (fast). Not security-critical — presence is observable.           |

For the critical case — detecting omitted key revocations — chain replay
is the ONLY sound mechanism. Authorization semantics (key membership,
signature verification, revocation effects) must be replayed in order.
No index can shortcut this.

## Implementations

| Backend           | Crate                | Status                   | Notes                                       |
| :---------------- | :------------------- | :----------------------- | :------------------------------------------ |
| Fjall (LSM-tree)  | `cyphr-index-fjall`  | Implemented (production) | No dedicated spec doc yet; see crate source |
| SQLite (B-tree)   | `cyphr-index-sqlite` | Retired (2026-07-08)     | Replaced by Fjall in the KV-index migration |
| In-memory HashMap | `cyphr-storage`      | Testing                  | `MemoryIndexer`                             |

### Fjall table layout

`cyphr-index-fjall` keeps one fjall keyspace ("partition") per logical index and
a `meta` partition recording the deriver's own claim of which partitions it has
produced. Every table is a derived cache of the blob store, cleared and refilled
by a rebuild, and a store recorded at an older schema version is discarded on
open and rebuilt (a newer one is refused).

| Partition         | Key                                                               | Value                      | Access                               |
| :---------------- | :---------------------------------------------------------------- | :------------------------- | :----------------------------------- |
| `tips`            | the PG's bytes                                                    | `TipState`                 | point lookup                         |
| `principals`      | the PG's bytes                                                    | `PrincipalSummary`         | point lookup; `principals_after`     |
| `commits`         | `commit_key`: PG length (`u32` BE), PG bytes, sequence (`u64` BE) | `CommitRow`                | range scan by sequence               |
| `digests`         | tagged-digest or blob-hash string                                 | every holder, `EntityRef`  | point lookup; also `is_blob_indexed` |
| `public_keys`     | length-prefixed thumbprint, then the introducing PG               | empty                      | range scan by thumbprint             |
| `aliases`         | Principal Root variant (tagged digest)                            | the PG it names            | point lookup                         |
| `index_branches`  | principal prefix, sequence, commit id                             | `BranchRow`                | range scan by principal              |
| `index_deaths`    | thumbprint (base64url)                                            | earliest cutoff and record | point lookup                         |
| `index_resyncs`   | principal prefix, asserted Principal Root, signer                 | `ResyncRow`                | range scan by principal              |
| `index_actions`   | principal prefix, action manifest hash                            | empty                      | range scan by principal              |
| `index_forks`     | principal prefix, fork record hash                                | empty                      | range scan by principal              |
| `index_pins`      | a verifier's URL                                                  | `PinRow`                   | point lookup                         |
| `index_positions` | principal prefix                                                  | `PositionRow`              | point lookup                         |

- **One shared digest partition.** Blob hashes and czds share `digests`,
  mirroring `MemoryIndexer`'s single `digest_index` map: no `Indexer` method
  exposes per-coz metadata directly, so a separate per-coz table would serve
  nothing.
- **Why `commits` length-prefixes the PG.** `tips` and `principals` are only
  read by exact key, where distinct byte strings never collide. `commits` is
  range-scanned, and a plain `pg ++ sequence` encoding is not range-safe: the
  range for principal `alice` would also contain every key of `alice2`, whose
  extra byte falls between the range's `0x00` and `0xFF` bounds, an injectivity
  gap that lets two principals share an accessible keyspace. A length prefix
  first makes the ranges of ids of different lengths disjoint, and ids of one
  length differ at their first differing byte.
- **Aliases.** `aliases` derives from the `pg` variants of the PG-establishing
  commit, so a principal is addressable by its PG in every hash variant (SPEC
  §3.7.1, §12.1) and never by a historical PR. An alias another principal
  holds is never re-pointed (the commit is refused), and a stored principal id
  outranks an alias on read.
- **Caches of blob records.** The fork, action, pin and position tables cache
  the branch, revoke, resync, action, pin and position records in the blob
  store (I1).
