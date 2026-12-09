# SPEC: Storage Engine

<!--
  SPEC document — coordination layer between protocol engine and persistent
  backends. Updated 2026-06-01 to reflect four-document split and research
  conclusions from a 2026-05-28 storage-object-model design sketch (no
  longer in the repository).

  This document governs the StorageEngine coordination layer. Backend-specific
  contracts are defined in their respective specs:
  - blob-store.md      — abstract BlobStore API
  - blob-store-fjall.md — Fjall BlobStore implementation
  - indexer.md          — abstract Indexer API (Fjall-backed `cyphr-index-fjall`
    is production; SQLite was retired 2026-07-08, see indexer.md)

  Source: SPEC.md §16, rs/cyphr-storage/, eml-storage-fjall.
  Authority: SPEC.md (Zamicol and nrdxp)

  The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
  "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
  document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when,
  and only when, they appear in all capitals, as shown here.
-->

## Domain

**Problem Domain:** Cyphr storage engine — the coordination layer between the
protocol engine (Principal, CommitScope, state computation) and persistent
backends. Governs write path ordering, read path assembly, recovery
orchestration, and the boundary between protocol-level types and
storage-level representations.

**Architectural Role:** The storage engine does NOT own storage or indexing
logic. It orchestrates a `BlobStore` and an `Indexer` to serve assembled
responses. The engine is the layer that the HTTP server programs against.

**Specification Split (2026-06-01):**

| Document                                     | Concern                                                        |
| :------------------------------------------- | :------------------------------------------------------------- |
| **This document**                            | Engine coordination: write/read paths, recovery, type boundary |
| [`blob-store.md`](blob-store.md)             | Abstract BlobStore API (backend-agnostic)                      |
| [`blob-store-fjall.md`](blob-store-fjall.md) | Fjall BlobStore implementation                                 |
| [`indexer.md`](indexer.md)                   | Abstract Indexer API (backend-agnostic)                        |

`cyphr-index-fjall` is the production Indexer implementation (see
[`indexer.md`](indexer.md) § Implementations); it has no separate
implementation-level spec document yet (unlike `blob-store-fjall.md`'s
split for the BlobStore side). The SQLite-backed Indexer was retired
2026-07-08 by the KV-index migration in favor of Fjall.

**Model Reference:**
[`principal-state-model.md`](../models/principal-state-model.md) (§4 AS/DS
duality). The TSML/EML formal model previously referenced here moved
upstream to the `eml` repository, which now carries the current
architectural description and proofs.

**Cross-references:**
[`state-tree.md`](state-tree.md) (MHMR computation, sort order, promotion),
[`transactions.md`](transactions.md) (commit atomicity, finality, arrow).

**Criticality Tier:** High — storage failures directly compromise principal
state integrity, cryptographic history, and recovery capability.

## Architecture

### Two-Layer Model

**[two-tier-separation]**: Storage MUST be organized as two independent
layers: a content-addressed BlobStore (Layer 0) and a relational Indexer
(Layer 1). The protocol engine MUST NOT have any awareness of storage
backends — it operates exclusively on in-memory types. Storage layers load
data, hand it to the protocol engine for validation, and persist validated
output.

The two layers are:

| Layer                      | Responsibility                                         | Backend                               | Spec                             |
| :------------------------- | :----------------------------------------------------- | :------------------------------------ | :------------------------------- |
| **Layer 0: Content Store** | Immutable content-addressed blobs (BLAKE3 → raw bytes) | Fjall (production), HashMap (testing) | [`blob-store.md`](blob-store.md) |
| **Layer 1: Query Index**   | Relational index: tips, chains, digests, keys          | Fjall (production), HashMap (testing) | [`indexer.md`](indexer.md)       |

**[separate-durability]**: Content store and index are **separate databases**
with independent durability. The content store is the durable source of
truth; the index is a derived, rebuildable projection. If the index is lost,
it is reconstructed from the content store via re-indexing. Cross-store
atomicity is not a correctness requirement — the engine's recovery semantics
handle partial failures.

**[crate-isolation]**: Implementation backends MUST be isolated in their
own crates, separate from the trait definitions. The trait crate defines
the abstract API; implementation crates depend on the trait crate and
bring in backend-specific dependencies. This keeps the generic layer
free of backend dependencies and makes it simple to add or swap
implementations.

```
rs/
├── cyphr-storage/          # Trait crate
│   ├── blob.rs             # BlobStore trait, Blake3Hash, errors
│   ├── index.rs            # Indexer trait, types, errors
│   ├── engine.rs           # StorageEngine<B, I> coordination
│   ├── blob/memory.rs      # MemoryBlobStore (testing)
│   └── index/memory.rs     # MemoryIndexer (testing)
│
├── cyphr-blob-fjall/       # BlobStore impl → depends on: cyphr-storage, fjall
│
└── cyphr-index-fjall/      # Indexer impl → depends on: cyphr-storage, fjall
```

In-memory implementations (`MemoryBlobStore`, `MemoryIndexer`) remain
in the trait crate because they carry no external dependencies and are
needed for testing the trait contracts themselves.

### Trust Model

The index is a conventional database providing _performance_ (fast lookups).
Trustless verification uses _chain replay_ — the `pre`-linked EML chain
has no gaps, so fetching the patch and filtering locally is trustless by
construction. The index does not provide authenticated query results or
completeness proofs. See [`indexer.md`](indexer.md) § "Trustless Verification
Model" for the full table.

## Type Declarations

```
-- Engine-Level Types (bridge between protocol and storage)

TYPE IndexableCoz = {
    blob_hash:    Blake3Hash,
    czd:          String,      -- Tagged protocol digest (primary czd variant)
    typ:          String,      -- Action type (e.g., "cyphr.me/cyphr/key/create")
    tmb:          String,      -- Signer thumbprint
    alg:          String,      -- Algorithm
    now:          i64,         -- Timestamp (Unix seconds)
    payload:      Option<String> -- Raw JSON pay object
}

TYPE IndexableCommit = {
    principal_id:      String,
    commit_ids:        [String],        -- MHMR variants
    sequence:          u64,
    pre:               Option<String>,  -- Prior PR (None for genesis)
    prs:               [String],        -- MHMR variants
    srs:               [String],        -- MHMR variants
    ars:               [String],        -- MHMR variants
    blob_hashes:       [Blake3Hash],    -- Per-coz BLAKE3 hashes
    cozies:            [IndexableCoz],  -- Per-coz metadata
    timestamp:         i64,
    keys:              [PublicKeyInfo]
}

TYPE IngestResult = { blob_hashes: [Blake3Hash] }

TYPE PatchEntry = {
    commit: CommitRef,     -- From index
    blobs:  [Blob]         -- From content store
}

TYPE PatchResponse = {
    principal_id: String,
    entries:      [PatchEntry]
}
```

## Constraints

### Write Path

**[validate-first-write]**: The write path MUST enforce the following
ordering:

1. **Parse**: Deserialize all raw coz blobs.
2. **Validate**: Verify all cryptographic signatures, state chain
   consistency, and Merkle root computation in-memory via the protocol
   engine (CommitScope).
3. **Finalize**: Obtain the immutable Commit with computed state digests.
4. **Persist**: Store blobs and index metadata.

- **PRE**: Raw coz blobs arrive at the storage engine.
- **POST**: Either all blobs are persisted and indexed (success), or no
  side effects occur (failure during validation). Persistence MUST NOT
  precede validation.

**[ingest-ordering]**: Within the persist phase, the engine MUST follow
this sequence:

1. **Store blobs**: Write all coz blobs to the BlobStore. Each write
   returns a `Blake3Hash`.
2. **Extract index metadata**: Parse each coz blob to extract universal
   Coz metadata (`typ`, `tmb`, `alg`, `now`, `czd`) and the raw `pay`
   JSON object. These become `IndexableCoz` entries. Public key bytes
   are extracted from the unsigned `keys` auxiliary field of the commit
   wire format (not from chain state — see `indexer.md` `PublicKeyInfo`).
3. **Index the commit**: Pass the assembled `IndexableCommit` (including
   `IndexableCoz` entries, state roots, MHMR digest variants, and key
   metadata) to the Indexer.

This ordering ensures that any indexed commit has its blob data available.
If blob storage succeeds but indexing fails, the system is in a
recoverable state (blobs exist but are not indexed; re-indexing will
discover them).

**[record-durable-first]**: The engine MUST make the record durable before
it writes the index, and MUST do so before the write returns. After the
blobs, the manifest, and the commit-log append are written and before the
first index write, the engine calls `BlobStore::persist` once, and a failure
refuses the write. This holds for every role (server, gossip, sync, CLI)
because every path that lands a commit goes through `submit_commit`; there
is no option to turn it off.

- **Why order**: Without it a power cut can leave the index ahead of the
  record, a tip whose blobs are gone, which recovery by re-indexing cannot
  repair, so atomicity of a commit (SPEC 19.5) would not hold.
- **Why before return**: Whatever signs over a commit, or releases it, does
  so only after `submit_commit` returns. An attestor's receipt or tip
  report over a commit a power cut could erase breaks the append-only
  record it asserts, and convicts an honest server of equivocation
  ([`receipts.md`](receipts.md) `[receipts-r-durable-before-sign]`). A
  client that releases a commit it can lose could sign again on the same
  `pre`, an implicit fork (SPEC 2.3.2).
- **The rule**: anything an attestor signs over, or tells a caller is
  recorded, is durable first. That is an accepted commit, a fork
  resolution (the promotion of a retained line), a retained rival (a
  principal in Error: the held statement names its heads and their
  first-seen times, and a power cut that erased the rival would restart
  the principal Active at the same height to sign over different heads),
  a revoke record (the `/revoke` response says it was durably
  recorded), and an action-only push (answered `201` with the stored
  blob hashes). Each syncs once, after its record is written and before
  it is visible to a reader or answered. There is no exemption: a write
  the server answers as recorded is durable.
- **Failure model**: `put` makes a write visible and survive a process
  crash. Only `persist` makes it survive power loss. The `persist` covers
  every record that shares the store's journal: the blobs and the commit
  logs, which one database holds.
- **Fail closed**: A failed `persist` fails the engine. A sync that fails
  can drop the pages it covered, and a later sync can then succeed over
  them, so the engine refuses every further write
  (`EngineError::DurabilityLost`) until the process restarts and replays
  what reached the disk. Every sync runs under one engine lock, so a sync
  queued behind a failed one finds the failure instead of trusting a
  success over the pages it dropped. fjall poisons its database on a failed write but
  not on a failed `persist`, so this is the engine's to enforce.
- **Cost**: One data sync per accepted commit, about 8 ms on a path of about
  40 ms. Syncing once per bundle of commits is deferred.

- **PRE**: Validation has succeeded; commit is finalized.
- **POST**: All blobs exist in the BlobStore. Index entry exists for the
  commit.

### Read Path

**[read-path-coordination]**: The engine's read path joins index and
content store. For `get_patch()`:

1. Query index for commit chain metadata (`CommitRef` list)
2. For each commit, fetch blob content from BlobStore by BLAKE3 hash
3. Assemble `PatchResponse` with metadata + content

For `get_entity()`:

1. Resolve tagged digest to `EntityRef` via index
2. Fetch blob content from BlobStore by `entity_ref.blob_hash`

Neither the BlobStore nor the Indexer can serve these responses alone.
The engine's coordination is the value.

### Recovery

**[recovery-reindex]**: After any failure during the persist phase, the
system MUST be recoverable by re-indexing. Re-indexing scans the BlobStore,
parses each blob, and reconstructs the Indexer state. This process MUST
produce an index identical to one built from a clean sequential ingest of
the same commits.

**[recovery-convergence]**: Re-indexing from the BlobStore MUST converge to
a consistent state in finite time.

### Hash Boundary

**[hash-boundary]**: The engine is the bridge between protocol hashes
(SHA-256/384/512, MHMR variants) and storage hashes (BLAKE3). The engine:

1. Receives finalized protocol state (PR, SR, AR with MHMR variants)
2. Formats all variants as tagged digest strings
3. Passes tagged strings to the Indexer for storage
4. Passes raw blob bytes to the BlobStore for content-addressed storage

The engine MUST format ALL active algorithm variants for each state
identifier, per [`indexer.md`](indexer.md) [digest-index-completeness].

## Hash Coordination Model

This section summarizes hash handling across tree types. Normative
constraints are defined in the referenced specs.

### Sorted Trees (KT, AT, ST, PT, DT, RT)

Recomputed from current members at each commit. The protocol engine
determines the active algorithm set post-mutation, computes MHMR variants
for all active algorithms, and the engine stores ALL variants in the
digest index per [digest-index-completeness].

### Commit Tree (CT)

Uses the EML data structure (SPEC.md §4.4, §12.2.2). Algorithm
transitions are handled by the TSML model: null constants for
pre-activation, frozen values for deactivated algorithms, incremental
frontier stacks.

**EML Internal State Persistence:** The EML's internal state (frontier
stacks, sealed node hashes, algorithm epoch metadata) is persisted through
the EML `Storage` trait — not in the Cyphr BlobStore. The Cyphr storage
engine treats the EML as an opaque subsystem that produces CR variants
on demand.

**Shared Keyspace Cooperation:** When using Fjall as the BlobStore backend,
the BlobStore and EML backend SHOULD share a single `Keyspace`
(see [`blob-store-fjall.md`](blob-store-fjall.md) [fjall-single-keyspace]).

### Data Action Indexing

Data actions (Level 4+) are individually signed Coz messages stored as
individual blobs. The digest index SHOULD include per-action entries mapping
each action's `czd` to its blob, in addition to the aggregate DR at each
commit.

## Storage-Protocol Hash Boundary

```
┌──────────────────────────────────────────────────────┐
│ Protocol Layer (in-memory)                           │
│                                                      │
│  SHA-256 / SHA-384 / SHA-512                         │
│  → MHMR variants of PR, SR, AR, KR, DR, CR, TR      │
│  → MultihashDigest = Map<HashAlg, Digest>            │
└─────────────┬────────────────────────────────────────┘
              │ validate-first boundary
┌─────────────▼────────────────────────────────────────┐
│ Storage Engine (coordination — this document)        │
│                                                      │
│  format_multihash() → TaggedDigest for ALL variants  │
│  IndexableCommit carries state digests               │
│  PatchResponse assembles index + blob content        │
└──────┬──────────────┬──────────────┬─────────────────┘
       │              │              │
┌──────▼──────┐ ┌─────▼──────┐ ┌────▼──────────────────┐
│ BlobStore   │ │ EML        │ │ Indexer (Layer 1)      │
│ (Layer 0)   │ │ (CT)       │ │                        │
│             │ │            │ │ TaggedDigest→EntityRef  │
│ BLAKE3→raw  │ │ Frontier   │ │ CommitRef, TipState     │
│ Immutable   │ │ stacks,    │ │ Rebuildable secondary   │
│ CAS, truth  │ │ node hash  │ │                        │
└─────────────┘ └────────────┘ └────────────────────────┘
       │                              │
       │ (Fjall)                      │ (Fjall — separate DB)
       ▼                              ▼
   blob-store-fjall.md           cyphr-index-fjall (no spec doc yet)
```

## Behavioral Properties

**[read-after-write]**: After `ingest_commit()` returns successfully, any
subsequent `get_tip()`, `get_patch()`, or `resolve_digest()` call for the
same principal MUST reflect the ingested commit's state.

- **Type**: Safety

## Verification

| Constraint               | Method      | Result | Detail                                                                                    |
| :----------------------- | :---------- | :----- | :---------------------------------------------------------------------------------------- |
| [two-tier-separation]    | agent-check | pass   | `StorageEngine<B, I>` generic over distinct traits                                        |
| [separate-durability]    | agent-check | pass   | cyphr-index-fjall (Layer 1) + cyphr-blob-fjall (Layer 0) are separate Fjall keyspaces/DBs |
| [validate-first-write]   | agent-check | pass   | submit_commit(): verify → finalize → persist                                              |
| [ingest-ordering]        | agent-check | pass   | Blobs stored before index_commit()                                                        |
| [record-durable-first]   | test        | pass   | sync_order.rs: one persist per accepted commit, before the first index write              |
| [read-path-coordination] | agent-check | pass   | get_patch() joins index + blobs                                                           |
| [recovery-reindex]       | agent-check | pass   | reindex() scans BlobStore, rebuilds index                                                 |
| [recovery-convergence]   | agent-check | pass   | reindex() terminates in finite time                                                       |
| [hash-boundary]          | agent-check | pass   | format_multihash_all() for all active variants                                            |
| [read-after-write]       | agent-check | pass   | Verified in integration tests                                                             |

## Implications

### Constraints delegated to sub-specs

The following constraints from the original monolithic spec are now defined
in their respective sub-specifications. They are NOT duplicated here.

**BlobStore constraints** (see [`blob-store.md`](blob-store.md)):
[blake3-content-address], [blake3-isolation], [blob-immutability],
[put-write], [digest-as-output], [max-blob-size], [get-by-hash],
[existence-check], [blob-iteration], [async-storage], [runtime-agnostic],
[send-sync], [no-protocol-hash-in-blobstore].

**Indexer constraints** (see [`indexer.md`](indexer.md)):
[index-secondary], [index-idempotent], [digest-index-completeness],
[alg-set-storage-transition], [per-action-indexing],
[no-stale-tip], [async-index], [runtime-agnostic-index], [send-sync-index],
[no-orphaned-index], [monotonic-sequence], [commit-chain-integrity].

**BlobStore implementation** (see [`blob-store-fjall.md`](blob-store-fjall.md)):
[fjall-single-keyspace], [fjall-partition-isolation], [no-partial-commit],
[fjall-put-mapping], [fjall-compaction], [fjall-iter-consistency].

**Indexer implementation**: `cyphr-index-fjall` is the production Indexer
(Fjall-backed). It has no dedicated implementation-level spec document yet
(unlike the BlobStore side's `blob-store-fjall.md` split) — schema/key-layout
design lives in the crate itself (`rs/cyphr-index-fjall/src/lib.rs`).
The SQLite implementation was retired 2026-07-08 by the KV-index
migration.

### For Testing

- **Property-based**: [index-idempotent], [monotonic-sequence], and
  [commit-chain-integrity] are natural candidates for proptest suites.
- **Recovery round-trip**: Store N commits, corrupt/delete the index,
  re-index from blobs, verify identical state.
- **Multi-algorithm**: Test with mixed key sets (ES256 + ES384) and verify
  ALL MHMR variants appear in the digest index.
- **Digest-as-output**: Verify that no write-path code pre-computes a
  BLAKE3 hash and passes it to the BlobStore.

### For Model

- The AS/DS duality (principal-state-model §4) is resolved at the storage
  level: AS uses append-only commit chain indexing; DS uses per-action
  `czd` indexing with mutable semantics. Both coexist within the same
  two-tier architecture.

### Resolved Questions

1. **Transactional ingest** — **RESOLVED: implementation-defined.** The
   [no-partial-commit] constraint expresses the goal (no permanently
   incomplete blob sets). The mechanism (batch writes, journaling, or
   idempotent recovery) is a backend concern.

2. **EML persistence path** — **RESOLVED: EML `Storage` trait.** The EML
   already persists its internal state through its own `Storage` trait. The
   Cyphr storage engine treats the EML as an opaque subsystem.

3. **DR digest index** — **RESOLVED: per-action indexing.** The digest index
   SHOULD include per-action `czd` entries. DR remains as a commit-level
   snapshot consistency check.

4. **Authenticated index** — **RESOLVED: rejected (2026-06-01).** Four
   authenticated index structures (JMT, sorted index tables, MSTs,
   distributed primitives) were evaluated and rejected. Chain replay
   provides trustless completeness for per-principal queries.

5. **Index backend** — **SUPERSEDED 2026-07-08 (KV-index migration).** The
   2026-06-01 SQLite decision below was reversed: `cyphr-index-sqlite` was
   retired and Fjall (`cyphr-index-fjall`) is the production Indexer. See
   [`indexer.md`](indexer.md) § Implementations. Original entry, kept for
   decision history: ~~SQLite replaces Fjall for the index layer. B-trees
   match the read-heavy workload; schema flexibility is critical for a
   pre-alpha protocol.~~

6. **Separate durability** — **RESOLVED: yes (2026-06-01).** Content store
   and index are separate databases. Cross-store atomicity is not a
   correctness requirement — recovery re-indexing handles partial failures.

7. **Recovery ordering** — **RESOLVED: deterministic (2026-06-01).** The
   commit wire format (`txs`, `txs_order`, `pre`) carries explicit ordering
   metadata (SPEC.md §4.6). Re-indexing follows `pre`-linked chain order
   and reads transaction/coz order directly from the commit structure.
   No permutation search or brute-force ordering is required or acceptable.
   The earlier implementation's permutation scan was an artifact of a flat
   blob model that did not preserve commit structure — that model is
   superseded by the current architecture which stores commits as
   self-describing bundles with explicit ordering.

8. **Blob scope** — **RESOLVED: protocol messages only (2026-06-01).** The
   BlobStore stores protocol messages (commits, transactions, actions) —
   NOT Data Tree payload data. DT actions reference external data by
   hash/URI; the actual data lives outside the protocol's blob service.
   See [`blob-store.md`](blob-store.md) § "Scope boundary".

9. **Witness storage** — **RESOLVED: no special treatment (2026-06-01).** A
   witness is itself a principal (SPEC.md §2.2.15). Its commits traverse
   the same protocol and storage path as any other principal's commits.
   No separate partition or special storage treatment is warranted.

## Implementation Notes

### Durability point

The engine makes a commit durable with one sync of the blob store's journal,
which holds the blobs and the commit logs alike. It is the one durability point
of every write that lands a commit, because every such write goes through
`submit_commit`, and it sits after the record (blobs, manifest, log) is written
and before the first index write, with its error propagated. It is always on:

- A power cut must not leave an index row whose blobs are gone (SPEC §19.5,
  atomic).
- An attestor signs receipts and tip reports over the commit. If a power cut
  could erase it, the restarted server would accept a rival at the same
  sequence and its two signatures would meet [`receipts.md`](receipts.md)'s
  equivocation predicate against an honest server.
- A client must not release a commit it could lose and then re-sign on the same
  `pre` (SPEC §2.3.2: implicit forks are prohibited).
- A held statement (a principal in Error) is signed over its retained rivals,
  so a rival is made durable before it is listed, as is a revoke record, and an
  action-only push is answered `201` only once its actions are durable.

Only a keyless server needs none of this, and a sync costs it about 8 ms on a
write of about 40, so there is no option to turn it off. A failed sync fails
the engine closed: fjall poisons its database on a failed write but not on a
failed `persist`, and a sync that fails can drop the dirty pages it covered, so
a later sync may succeed over them. From the first failure every write is
refused until the process restarts and replays what reached the disk. All syncs
run under one async lock: two writes to different principals can both pass the
writable check, and if the first's sync fails the kernel drops the dirty pages
of both, so the second's sync, queued behind it, would report success over
pages that are gone. Under the lock the second finds the flag the first set,
and the lock costs no throughput because the journal lock already serialises
syncs.

### Key death at admission

Every path that hands the engine a bundle passes one refusal check (SPEC §6.4):
a coz signed by a revoked key and dated at or after the key's cutoff is
refused. The cutoff is this node's receipt time of the revoke; a key revoked
inside a commit has the commit's receipt as its cutoff on every branch.

- **Not retroactive.** History a key signed before the cutoff stands, so a node
  that learned the revoke first still syncs it. A revoke judges nothing already
  held (SPEC §14.12), so no verified state changes when one is recorded.
- **What is not refused.** Introducing a key (the introduction is the
  introducer's act, not the key's) and a `key/revoke` transaction coz, whichever
  key it names (SPEC §6.4: "sign a standard revoke, a subsequent `key/delete`
  ... and commit"). A key a commit of the chain revoked is never re-introduced,
  which is the core's rule, since it remembers every in-chain revoke; a naked
  revoke is in no commit's causal past, so a rule that depended on it would
  split holders of the same messages.
- **Residual windows.** A coz the revoked key signs, dated between two holders'
  receipt times of its revoke, is admitted by one and refused by the other, and
  nothing re-joins them (SPEC §14.12). The key's holder chooses `now`, so a
  holder of a compromised key can date a commit below the cutoff; witness
  timestamps answer that, and the owner recovers by mutating forward (SPEC
  §14.12). Where that leaves both branches extended, the fork is in Error and
  the exit is a resync PoP asserting the owner's tip (SPEC §15.8 item 2).
- **Refusal only.** The check reads each coz's declared signer, `typ` and `now`
  before any signature is checked, so a forgery can at worst refuse the bundle
  it travels in; it must never admit or authorize on these fields.

### Rivals and branches

Retaining a refused bundle as a rival is one forward pass: the stored chain
replays once onto a private in-memory Commit Tree (replaying over the durable
log would hit a leaf mismatch), and at each position a clone tries the bundle
through the admission path's own verification. There is no cheaper pre-check,
so a bundle nothing of the principal signed costs the replay, which the rate
limits and retention caps bound. Testing a bundle as the extension of a
retained rival replays the canonical prefix once per retained rival, because a
retained commit's `pre` is bound only inside its arrow, `MR(pre, fwd, TMR)`,
and the engine stores no verifiable `pre` per retained commit to resume from;
only an authenticated bundle reaches that pass.

### Crash-window recovery cost

The engine heals the ingest crash window (a manifest durably stored with no
index entry yet) lazily, with one full manifest scan on its first use. The
scan, not an orphan pre-check, is the mechanism full recovery relies on, and
`index_commit` is idempotent, so a healthy store's scan is a pure read that
runs at most once per instance. The full rebuild replays the whole store twice,
the first time into a throwaway in-memory index; the quarantine set is written
before the index is cleared, so a crash between the clear and the re-index
cannot re-admit a quarantined manifest. It is an operator-run recovery, so the
cost is accepted.
