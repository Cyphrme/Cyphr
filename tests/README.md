# Cyphr Test Fixtures

Language-agnostic integration test fixtures for Cyphr protocol implementations.

## Overview

This directory contains a **two-tiered fixture system**:

1. **Intent files** (`intents/*.toml`) — Human-readable test definitions
2. **Golden files** (`golden/**/*.json`) — Generated fixtures with real cryptographic signatures

Implementors in any language can consume the golden JSON files directly. The intent files are only needed if you want to understand the test logic or regenerate fixtures.

## Directory Structure

```
tests/
├── keys/
│   └── pool.toml         # Shared key pool (named keys; numbered keys derive from its seed)
├── intents/
│   └── *.toml            # Source intent files that regenerate golden/ fixtures
├── e2e/
│   └── *.toml            # Human-readable test definitions (intent files)
├── golden/
│   └── <category>/*.json # Generated fixtures (one JSON per test case)
└── README.md
```

---

## For Implementors (Consuming Golden Files)

### Test Flow

For each JSON file in `golden/`:

1. **Parse the fixture** — Load the JSON and extract `principal`, `genesis_keys`, `commits`, `digests`, `expected`
2. **Create Principal** — Use `genesis_keys` to create genesis (full key material provided)
3. **Apply commits** — For each line in `commits`, record its `actions`, then apply each transaction of `txs` as one transaction (its cozies verified against the state it meets, then applied together); verify czd matches `digests[i]`
4. **Verify state** — Assert computed state matches `expected`
5. **Handle errors** — If `expected.error` is set, verify the last transaction fails with that error

### Golden File Format

```json
{
  "name": "test_name",
  "principal": ["key_name_1", "key_name_2"],
  "setup": {
    "revoke_key": "key_name",
    "revoke_at": 1699999999
  },
  "genesis_keys": [
    {"alg": "ES256", "pub": "<base64url>", "tmb": "<base64url>"}
  ],
  "commits": [
    {
      "v": 2,
      "txs": [
        [
          {
            "pay": {"typ": "cyphr.me/cyphr/key/create", "now": 1700000000, ...},
            "sig": "<base64url>"
          }
        ],
        [{"pay": {"typ": "cyphr.me/cyphr/commit/create", ...}, "sig": "<base64url>"}]
      ],
      "keys": [
        {"alg": "ES256", "pub": "<base64url>", "tmb": "<base64url>", "tag": "...", "now": 0}
      ],
      "commit_id": "<alg:base64url>",
      "ar": "<alg:base64url>",
      "sr": "<alg:base64url>",
      "pr": "<alg:base64url>"
    }
  ],
  "digests": ["<czd_base64url>"],
  "expected": {
    "key_count": 2,
    "level": 3,
    "kr": "<alg:base64url>",
    "ar": "<alg:base64url>",
    "sr": "<alg:base64url>",
    "pr": "<alg:base64url>",
    "tr": "<alg:base64url>",
    "cr": "<alg:base64url>",
    "dr": "<base64url>",
    "pg": "<alg:base64url>",
    "txs_order": ["<alg:base64url>"],
    "merge_status": "Merged",
    "error": "ErrorName"
  }
}
```

#### Field Descriptions

| Field           | Description                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `principal`     | Key names from pool (for reference)                                                                                                                                                                                                                                                                                                                                                                   |
| `genesis_keys`  | Full key material for genesis creation                                                                                                                                                                                                                                                                                                                                                                |
| `commits`       | Bundle lines (format `v` 2), one per commit or per run of data actions: `txs` (SPEC 4.6.2: a list of transactions, each a list of `{pay, sig}` cozies, the commit transaction last), `keys` (the keys its key-introducing cozies name by `id`), `actions` (data actions, recorded before the transactions; an action-only line holds only these), and the computed `commit_id`/`ar`/`sr`/`pr` digests |
| `digests`       | Coz digests (czd) parallel to flattened transactions, for verification                                                                                                                                                                                                                                                                                                                                |
| `naked_revokes` | Naked revokes (SPEC 6.4) ending the principal's history: `{pay, sig, keys}` envelopes, `keys` an array of the one key that signed, each verified as a naked revoke of a genesis key                                                                                                                                                                                                                   |
| `peer`          | Two-principal tests only: the second principal's `principal` and `commits`, replayed after the first's                                                                                                                                                                                                                                                                                                |
| `expected`      | Expected state after all commits applied — see Expected State Fields below                                                                                                                                                                                                                                                                                                                            |

#### Expected State Fields

| Field                                            | Description                                                                                                                                                     |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `key_count`                                      | Number of active keys after all commits                                                                                                                         |
| `level`                                          | Principal level (1-4) after all commits                                                                                                                         |
| `kr`                                             | Key Root digest (`alg:base64url`), or `null` when absent (see below)                                                                                            |
| `ar`                                             | Auth Root digest (`alg:base64url`), or `null` when absent (see below)                                                                                           |
| `sr`                                             | State Root digest (`alg:base64url`), or `null` when absent (see below); promotes from AR when no Data Root is present, otherwise the tree root over AR and DR   |
| `pr`                                             | Principal Root digest (`alg:base64url`)                                                                                                                         |
| `tr`                                             | Commit ID digest of the final commit (`alg:base64url`; accepts legacy alias `ts`)                                                                               |
| `cr`                                             | Commit Root digest (`alg:base64url`); not yet present in the persisted fixture corpus, exercised by `test_fixtures::golden::tests::test_generate_single_commit` |
| `dr`                                             | Data Root digest (Level 4, base64url, single algorithm)                                                                                                         |
| `pg`                                             | Principal Genesis digest (`alg:base64url`); empty string when there is no prior genesis state                                                                   |
| `error`                                          | Expected error name, if the last transaction is expected to fail                                                                                                |
| `txs_order`                                      | The TX of each transaction of the last commit, TX = MR(czd₀, czd₁?, ...) (SPEC 3.7.5, 4.6.3), stated when that commit holds a transaction of more than one coz  |
| `merge_status`                                   | Two-principal tests: `merge_status` of the principal (source) into its `peer` (target), `None`, `Pending` or `Merged` (SPEC 11.5.1)                             |
| `multihash_kr` / `multihash_ar` / `multihash_pr` | Per-algorithm KR/AR/PR variants, present for multi-algorithm principals (SPEC §14)                                                                              |

#### Absent roots

A Dead principal (every key revoked, SPEC §3.1 and §11) has no KT, and an
empty component is omitted from a root (SPEC §3.7). The commit that leaves it
so has no KR and no AR; its SR is the Data Root alone when it holds data and
is absent otherwise; its PR is the CR when SR is absent. The hashes of that
commit use the algorithm set in force before it.

`expected.kr`, `expected.ar` and `expected.sr` write such an absent root as
JSON `null`. A field that is missing altogether is a malformed vector, not an
absent root: an implementation must not read a missing field as `null`. An
implementation checks a `null` by asserting the principal has no such root. In
a `commits[]` entry `ar` and `sr` follow the same rule: `null` for an absent
root, and a missing field is malformed. `null` is the only encoding of
absence.

### Test Categories

| Category                  | Path                              | Description                                          |
| ------------------------- | --------------------------------- | ---------------------------------------------------- |
| `mutations`               | `golden/mutations/`               | Transaction mutations (key/add, key/delete, etc.)    |
| `multi_key`               | `golden/multi_key/`               | Multi-key principal operations                       |
| `algorithm_diversity`     | `golden/algorithm_diversity/`     | Cross-algorithm key management                       |
| `state_computation`       | `golden/state_computation/`       | State digest verification (KR, CommitID, AR, SR, PR) |
| `edge_cases`              | `golden/edge_cases/`              | Ordering, idempotency, combined operations           |
| `actions`                 | `golden/actions/`                 | Level 4 action recording                             |
| `errors`                  | `golden/errors/`                  | Error condition rejection tests                      |
| `data_action_constraints` | `golden/data_action_constraints/` | Constraints over data actions                        |
| `structural_constraints`  | `golden/structural_constraints/`  | Structural validation algorithms                     |
| `key_auth`                | `golden/key_auth/`                | Revoked keys, at genesis and after                   |
| `last_key`                | `golden/last_key/`                | Finalizer must be active; revoked key stays in KT    |
| `transaction_grouping`    | `golden/transaction_grouping/`    | Multi-coz transactions: TX, TR, one `typ`            |
| `merge`                   | `golden/merge/`                   | Two-principal merge and ack                          |

### Setup Modifiers

Some tests require setup before the main operation:

- `setup.revoke_key`: The genesis key, handed to genesis already carrying a revocation; genesis refuses it (`KeyRevoked`, SPEC 6.4, 7.7)
- `setup.revoke_at`: Timestamp of that revocation

### Error Tests

Tests with `expected.error` verify that operations are correctly rejected:

| Error                  | Trigger                                   |
| ---------------------- | ----------------------------------------- |
| `UnknownKey`           | Signer not in principal's key set         |
| `KeyRevoked`           | Signer key is revoked                     |
| `NoActiveKeys`         | Self-revoke of last key (Level 1 guard)   |
| `DuplicateKey`         | Adding key already in KR                  |
| `TimestampPast`        | Transaction timestamp older than previous |
| `UnsupportedAlgorithm` | Genesis with unsupported algorithm        |

---

## Key Pool Reference

The `keys/pool.toml` contains all test keys. Use key `name` fields from `principal` array to look up keys.

| Name              | Algorithm | Notes                              |
| ----------------- | --------- | ---------------------------------- |
| `golden`          | ES256     | Primary test key (SPEC §15.1)      |
| `alice`           | ES256     | Multi-key testing                  |
| `bob`             | ES256     | Multi-key testing                  |
| `carol`           | ES256     | Multi-key testing                  |
| `key_a`           | ES256     | Transaction target                 |
| `key_b`           | ES256     | Transaction target (public only)   |
| `diana_es384`     | ES384     | Algorithm diversity (SHA-384)      |
| `eve_ed25519`     | Ed25519   | Algorithm diversity (SHA-512)      |
| `unsupported_key` | RS256     | Error test (unsupported algorithm) |

### Numbered keys and repeated items

Large vectors (more than 256 keys or collection items, SPEC §4) would be
unreadable if every key and item were written out, so intents have two
shorthands. The generator expands both when it loads an intent; golden
files carry the long form, so a consumer sees only plain names and ids.

**Numbered keys.** The pool derives keys `#0` to `#299` on load from a
public seed (the `[pool.numbered]` table in `keys/pool.toml`): key `#n` is
the Ed25519 key whose private half is `SHA-256(seed "/" n)`, `n` in
decimal. The same number always gives the same key. A `principal` entry
`"#a..#b"` names the numbered keys `#a` through `#b` inclusive, so
`principal = ["#0..#256"]` is 257 genesis keys. A single `"#n"` works
anywhere a key name does (`signer`, `target`). These keys are generated
test material, not secrets; a consumer resolves `#n` through the same
derivation or reads the `genesis_keys` in the golden.

**Repeated items.** A commit with `repeat = { from = 0, count = 255 }`
repeats its `tx` list once for each `n` in `from` to `from + count`
(excluding the end), replacing `{n}` in every `target`. A `target` of
`nonce:<n>` is the id of nonce item `n`: the SHA-256-shaped value whose
bytes are `n` as a big-endian `u16` followed by thirty `0xEE` bytes. This
is how the n-arity vectors in `intents/mutations.toml` state 300 nonce
transactions in a few lines:

```toml
[[test.commit]]
repeat = { from = 0, count = 300 }
tx = [
  [
    { now = 1700000000, signer = "golden", target = "nonce:{n}", typ = "cyphr.me/cyphr/AT/nonce/create" },
  ],
]
```

---

## Intent File Specification

Intent files define tests in a declarative TOML format. The generator produces golden JSON with real signatures.

### Core Structure

```toml
[[test]]
name      = "test_name"        # Unique test identifier
principal = ["key1", "key2"]   # Genesis key names from pool
```

### Test Types

#### 1. Genesis-Only Test

Tests principal creation with no operations. Verifies initial state.

```toml
[[test]]
name      = "ks_single_key_promotion"
principal = ["golden"]

[test.expected]
key_count = 1
level     = 1
```

#### 2. Single-Commit Transaction Test

```toml
[[test]]
name      = "key_add_increases_count"
principal = ["golden"]

[[test.commit]]
tx = [[{now = 1700000000, signer = "golden", target = "key_a", typ = "cyphr.me/cyphr/key/create"}]]

[test.expected]
key_count = 2
level     = 3
```

#### 3. Multi-Commit Transaction Test

```toml
[[test]]
name      = "transaction_sequence_replay"
principal = ["golden"]

[[test.commit]]
tx = [[{now = 1700000001, signer = "golden", target = "key_a", typ = "cyphr.me/cyphr/key/create"}]]

[[test.commit]]
tx = [[{now = 1700000002, signer = "golden", target = "key_b", typ = "cyphr.me/cyphr/key/create"}]]

[test.expected]
key_count = 3
```

#### 4. Action Test (Level 4)

Single or multiple actions use the same `[[test.action]]` array-of-tables syntax.

```toml
[[test]]
name      = "multiple_actions_sorted"
principal = ["golden"]

[[test.action]]
msg    = "First action"
now    = 1700000001
signer = "golden"
typ    = "cyphr.me/action"

[[test.action]]
msg    = "Second action"
now    = 1700000002
signer = "golden"
typ    = "cyphr.me/action"

[test.expected]
level = 4
```

#### 5. Combined Transaction + Action Test

```toml
[[test]]
name      = "action_after_key_add"
principal = ["alice"]

[[test.commit]]
tx = [[{now = 1700000001, signer = "alice", target = "bob", typ = "cyphr.me/cyphr/key/create"}]]

[[test.action]]
msg    = "Action signed by newly added key"
now    = 1700000002
signer = "bob"
typ    = "cyphr.me/action"

[test.expected]
key_count = 2
level     = 4
```

#### 6. Error Test with Setup

```toml
[[test]]
name      = "implicit_genesis_refuses_revoked_key"
principal = ["golden"]

[test.setup]
revoke_key = "golden"
revoke_at  = 1700000000

[test.expected]
error = "KeyRevoked"
```

#### 7. Error Test with Override

```toml
[[test]]
name      = "err_empty_commit"
principal = ["golden"]

[[test.commit]]
tx = []

[test.override]
empty_commit = true

[test.expected]
error = "[commit-one-or-more]"
```

### Intent Field Reference

| Field                   | Type     | Description                                                                                                                                          |
| ----------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`                  | string   | **Required.** Unique test identifier                                                                                                                 |
| `principal`             | string[] | **Required.** Genesis key names from pool                                                                                                            |
| `setup.revoke_key`      | string   | Genesis key revoked before genesis                                                                                                                   |
| `setup.revoke_at`       | i64      | Revocation timestamp                                                                                                                                 |
| `commit[]`              | array    | Commit sequence; each contains `tx` (list-of-lists)                                                                                                  |
| `commit.finalizer`      | string   | Key that signs the commit's closing `commit/create`; it must be active after the commit's transactions, and an error vector may name one that is not |
| `commit.tx[][]`         | array    | Transaction list; each tx is a list of cozies                                                                                                        |
| `tx.target`             | string   | Key name whose thumbprint is the pay `id`                                                                                                            |
| `tx.id`                 | string   | Pay `id` stated verbatim, in place of `target`                                                                                                       |
| `tx.merge_from`         | string[] | Merge `merge_from` by reference, `self:<n>`/`peer:<n>` (a PR held after commit `n`)                                                                  |
| `tx.merge_to_pr`        | string   | Merge `merge_to_pr` by the same reference                                                                                                            |
| `peer.principal`        | string[] | Second principal's genesis key names                                                                                                                 |
| `peer.commit[]`         | array    | Second principal's commits, after the first's                                                                                                        |
| `action[]`              | array    | Action sequence (Level 4 data recording)                                                                                                             |
| `action[].typ`          | string   | Action type (usually `cyphr.me/action`)                                                                                                              |
| `action[].now`          | i64      | Action timestamp                                                                                                                                     |
| `action[].signer`       | string   | Action signer key name                                                                                                                               |
| `action[].msg`          | string   | Action message content                                                                                                                               |
| `override.tmb`          | string   | Override `tmb` field (for UnknownKey tests)                                                                                                          |
| `expected.key_count`    | int      | Expected active key count                                                                                                                            |
| `expected.level`        | int      | Expected principal level (1-4)                                                                                                                       |
| `expected.error`        | string   | Expected error name                                                                                                                                  |
| `expected.merge_status` | string   | Expected `merge_status` into the peer                                                                                                                |

---

## Regenerating Fixtures

After modifying intent files:

```bash
cd rs
cargo run -p fixture-gen -- \
  --pool ../tests/keys/pool.toml \
  generate -r ../tests/intents/ ../tests/golden/
```

---

## Current Test Coverage

### Golden Tests (Pre-Computed Fixtures)

| Category                | Tests   |
| ----------------------- | ------- |
| actions                 | 7       |
| algorithm_diversity     | 3       |
| data_action_constraints | 1       |
| edge_cases              | 4       |
| embedding               | 2       |
| errors                  | 23      |
| key_auth                | 3       |
| lifecycle               | 10      |
| merge                   | 4       |
| multi_key               | 4       |
| mutations               | 22      |
| numbered_keys           | 4       |
| state_computation       | 9       |
| structural_constraints  | 2       |
| transaction_grouping    | 4       |
| witness                 | 2       |
| **Total**               | **104** |

---

## E2E Tests (Dynamic Intent-Driven)

In addition to golden tests, `tests/e2e/` contains **intent files** that are parsed at runtime to generate and verify tests dynamically. These provide round-trip verification:

1. Parse TOML intent
2. Generate transactions with real signatures
3. Apply to Principal
4. Export entries
5. Re-import and verify state matches

### E2E Intent Files

| File                       | Tests   | Description                                                                                    |
| -------------------------- | ------- | ---------------------------------------------------------------------------------------------- |
| `round_trip.toml`          | 5       | Export/import round-trip verification                                                          |
| `genesis_load.toml`        | 4       | Genesis creation and initial state                                                             |
| `edge_cases.toml`          | 4       | Algorithm diversity, large history, timing                                                     |
| `error_conditions.toml`    | 9       | Error rejection (revoked, timestamp order)                                                     |
| `multihash_coherence.toml` | 2       | Multi-algorithm state coherence (SPEC §14)                                                     |
| `e2e_features.toml`        | 179     | Generated feature-coverage matrix: 16 features across 4 tiers (see `generate_e2e_features.py`) |
| **Total**                  | **203** |                                                                                                |

### Running E2E Tests

**Go:**

```bash
cd go && go test ./cyphr/... -run TestE2E
```

**Rust:**

```bash
cd rs && cargo test -p cyphr-storage --test e2e
```

---

## Grand Total: 257 Integration Tests

| Type         | Tests   |
| ------------ | ------- |
| Golden       | 47      |
| E2E          | 210     |
| **Combined** | **257** |
