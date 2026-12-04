+++
title       = "CLI Reference"
description = "Command-line interface for the Cyphr protocol"
weight      = 2
toc         = true
+++

## Installation

```bash
cargo install cyphr-cli
```

Or build from source:

```bash
git clone https://github.com/Cyphrme/Cyphr
cd Cyphr/rs
cargo install --path cyphr-cli
```

## Global Options

Every command accepts these flags:

| Flag                  | Default             | Description                                                       |
| --------------------- | ------------------- | ----------------------------------------------------------------- |
| `--store`             | `file:./cyphr-data` | Storage backend URI                                               |
| `--keystore`          | `./cyphr-keys.json` | Path to private key file                                          |
| `--authority`         | `cyphr.me`          | Authority domain for transaction `typ` URIs                       |
| `--format`            | `table`             | Output format: `table` or `json`                                  |
| `--peer-timeout-secs` | `30`                | Seconds a peer request may take in total                          |
| `--allow-cleartext`   | off                 | Allow plain `http://` to a peer that is not loopback              |
| `--total-check`       | off                 | Rebuild the index on startup instead of updating it incrementally |

Keys in the keystore are software-held and unencrypted. Keep the keystore in a
directory only you can reach; the CLI warns when it is not.

Every hash is written with its algorithm label, `ALG:digest` (for example
`SHA-256:...`), whether the CLI prints it or reads it: principals, key
thumbprints, anchors and roots. Every flag that takes a thumbprint, an
`--identity` (the Principal Genesis, PG) or an `--anchor` requires that form. A
bare digest is refused with an error showing the labelled form; the CLI never
guesses an algorithm from a digest's width.

Commands that report a standing or send to a peer (`verify`, `audit`, `push`)
exit `1` after printing their answer when a peer is behind or forked, the
principal is in Error, or a peer failed to answer. Every other failure also
exits `1`, with the reason on standard error.

## Commands

### `cyphr init`

Create a new identity. Generates a key pair and a Level 1 principal by
default.

```bash
# Implicit genesis — generates a new ES256 key
cyphr init

# Implicit genesis — with a specific algorithm
cyphr init --algo Ed25519

# Implicit genesis — using an existing key from the keystore
cyphr init --key <ALG:thumbprint>

# Explicit genesis — multiple keys (Level 3)
cyphr init --keys <ALG:tmb1>,<ALG:tmb2>

# Implicit genesis, and publish the genesis commit now
cyphr init --genesis-commit
```

| Flag               | Default | Description                                                                                                                                            |
| ------------------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--algo`           | `ES256` | Algorithm for genesis key (ES256, ES384, ES512, Ed25519)                                                                                               |
| `--key`            | —       | Use existing key from keystore (by thumbprint)                                                                                                         |
| `--keys`           | —       | Comma-separated thumbprints for explicit (multi-key) genesis                                                                                           |
| `--genesis-commit` | off     | Also sign and store the genesis commit (single-key `init` otherwise leaves a principal with no commit; `--keys` with more than one key always commits) |

`init` prints the identity under its name: `pg:` once the genesis commit exists,
`pr:` (the Principal Root, which names the principal before then) otherwise.

A principal with no commit has nothing for `cyphr push` to send, and `key add`,
`data action` and `data commit` refuse it. `cyphr upgrade` commits it later.

### `cyphr upgrade`

Create the genesis commit of a Level 1 identity that `init` left without one
(SPEC 5.1). The principal and its identifier stay the same. Refused on an
identity that already has a commit.

```bash
cyphr upgrade --identity <pg>
```

| Flag         | Required | Description                      |
| ------------ | -------- | -------------------------------- |
| `--identity` | yes      | Principal Genesis (`ALG:digest`) |

`key add --upgrade`, `data action --upgrade` and `data commit --upgrade` make
the genesis commit as part of the command instead of refusing.

### `cyphr key generate`

Generate a new key pair and store it in the keystore. Does not associate it
with any identity.

```bash
cyphr key generate
cyphr key generate --algo Ed25519
cyphr key generate --algo ES256 --tag "laptop"
```

| Flag     | Default | Description                      |
| -------- | ------- | -------------------------------- |
| `--algo` | `ES256` | Algorithm                        |
| `--tag`  | —       | Human-readable label for the key |

### `cyphr key add`

Add a key to an existing identity. Produces a signed `key/create`
transaction, commits it, and persists the updated state.

```bash
# Add a specific key from the keystore
cyphr key add --identity <pg> --key <tmb> --signer <signer-tmb>

# Generate and add a new key in one step
cyphr key add --identity <pg> --signer <signer-tmb>
```

| Flag         | Required | Description                                                        |
| ------------ | -------- | ------------------------------------------------------------------ |
| `--identity` | yes      | Principal Genesis                                                  |
| `--key`      | no       | Thumbprint (`ALG:digest`) of key to add (generates one if omitted) |
| `--signer`   | yes      | Thumbprint of the signing key (must be active)                     |
| `--upgrade`  | no       | On a Level 1 identity, make the genesis commit first, not refuse   |

### `cyphr key delete`

Remove a key from an identity without marking it compromised (SPEC 6.2).

```bash
cyphr key delete --identity <pg> --key <tmb> --signer <signer-tmb>
```

### `cyphr key replace`

Swap a key for a new one in one commit (SPEC 6.3). `--signer` is the key being
replaced, and it signs; `--key` is the new key (generated if omitted).

```bash
cyphr key replace --identity <pg> --signer <old-tmb> --key <new-tmb>
```

### `cyphr key revoke`

Revoke a key of an identity in a commit, signed by that key. The protocol only
supports **self-revoke** — the key being revoked must be the signer.

```bash
cyphr key revoke --identity <pg> --key <tmb> --signer <tmb>
```

A key that revokes itself signs nothing after that transaction, so another
active key held in the keystore must close the commit. A commit cannot revoke
or delete a principal's last key; that ends only with a naked revoke.

### `cyphr key naked-revoke`

Sign a revoke with the key itself, outside any commit (SPEC 6.4). The revoke
names no principal and changes no chain; each server that accepts it refuses
further use of the key. This is how a last key ends, and how a key reported
lost is cut off at once.

```bash
cyphr key naked-revoke --key <tmb> --msg "lost with the phone" --peer http://127.0.0.1:8080
```

| Flag     | Required | Description                                                                                     |
| -------- | -------- | ----------------------------------------------------------------------------------------------- |
| `--key`  | yes      | Thumbprint of the key to revoke, which must be in the keystore                                  |
| `--msg`  | no       | Why the key is compromised                                                                      |
| `--peer` | no       | Server to send the revoke to (repeatable); without it, `--format json` prints the signed revoke |

### `cyphr key request` and `cyphr key accept`

Pair a new device. `request` generates a key on the new device and signs a
pairing request with it as proof of possession; the private key never leaves
the device. `accept` runs on a device already in the principal and commits the
requested key.

```bash
# On the new device
cyphr key request --identity <pg> --file request.json

# On a device already in the principal
cyphr key accept --identity <pg> --signer <tmb> --file request.json
```

`accept` refuses a request whose signature does not verify, that names another
identity, or whose `now` is more than `--window` seconds (default 300) from the
accepting device's clock. The request carries no nonce, so within the window a
captured request can be accepted again.

### `cyphr key list`

List keys. Without `--identity`, lists all keys in the local keystore.
With `--identity`, lists active keys for a specific principal.

```bash
# List keystore keys
cyphr key list

# List active keys for an identity
cyphr key list --identity <pg>
```

### `cyphr data action`, `data commit`, `data submit`

Sign a data action and record it locally, commit the recorded actions, and
send a signed action to a peer.

```bash
cyphr data action --identity <pg> --signer <tmb> --msg "hello"
cyphr data commit --identity <pg> --signer <tmb>
cyphr data action --identity <pg> --signer <tmb> --msg "hello" --sign-only > action.json
cyphr data submit --identity <pg> --peer http://127.0.0.1:8080 --file action.json
```

An action enters the principal's data tree only; `data commit` signs the
`ds/create` that puts their root into the principal's state. `push` sends
recorded actions ahead of the commits. Each stored action and each commit counts
once against a server's per-principal write quota.

### `cyphr inspect`

Display the identity's state: its PR (Principal Root), PG (Principal Genesis),
the KR and AR digests, its active keys, and its commit count.

```bash
cyphr inspect --identity <pg>
```

Example table output:

```text
Identity: SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE

State:
  PR: SHA-256:ocjme6wOZieVX1gxQdhtrWmjXWmRbZAu2fQjK_VPVyE
  PG: SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE
  KR: SHA-256:OwiVuCvS9ekm3t5UxcO0GZiQjm56fvyWwQ6oO2k-5YI
  AR: SHA-256:OwiVuCvS9ekm3t5UxcO0GZiQjm56fvyWwQ6oO2k-5YI

Active Keys (2):
  SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE (ES256) [-]
  SHA-256:5ZRFgfYx7Z4Lx8iafWuiLMUCZOPJa1uWM5H6X3eM1ys (ES256) [-]

Commits: 2
```

### `cyphr tx list`

List all transactions (cozies) for an identity, across all commits.

```bash
cyphr tx list --identity <pg>
```

### `cyphr tx verify`

Verify the full transaction chain for an identity. Replays all commits from
genesis, recomputes state digests, and confirms they match stored values.

```bash
cyphr tx verify --identity <pg>
```

Example output:

```text
Verification: OK
  Identity: SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE
  Commits: 2 verified
  Transactions: 5 verified
  PR: SHA-256:ocjme6wOZieVX1gxQdhtrWmjXWmRbZAu2fQjK_VPVyE
```

### `cyphr export`

Export an identity to a JSONL (JSON Lines) file. Each line is one
serialized commit.

```bash
cyphr export --identity <pg> --output principal.jsonl
```

### `cyphr import`

Import an identity from a JSONL file.

```bash
cyphr import --input principal.jsonl
```

### `cyphr push`

Send the commits (and recorded data actions) a peer lacks. A peer holding a
newer tip is refused, as is a peer whose history differs from the local one:
the command prints the parting point and what each side holds after it, and you
choose. `cyphr fetch --trust-remote` resolves toward the peer's line;
`--assert-local` sends the local commits as a fork.

```bash
cyphr push --identity <pg> --peer http://127.0.0.1:8080
```

### `cyphr fetch`

Pull and verify a peer's commits into the local store. Local commits that differ
from the peer's are refused and nothing changes. `--trust-remote` ingests the
peer's line beside the local one and resolves toward it as `resync` does,
signing a proof with a keystore key active at the peer's tip. The local commits
after the parting point stay held as a retained branch; nothing is removed.

```bash
cyphr fetch --identity <pg> --peer http://127.0.0.1:8080
```

### `cyphr verify`, `watch`, `audit`

`verify` reports a principal's standing from the local view and the peers you
name, replaying each peer's chain rather than believing its answer. `watch` runs
`verify` on a timer (`--interval-secs`, `--rounds`). `audit` runs `verify` and
prints the evidence held in full: both branches of a fork, the resolving key,
and the naked revokes.

```bash
cyphr verify --identity <pg> --peer http://127.0.0.1:8080 --peer http://127.0.0.1:8081
```

```text
Standing: Active
  tip: SHA-256:NzP_1qCRDmKvc-s9UUKtxOgkFnlLGMqGXxN-JVpnGN0
  anchor: SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE (trusted-genesis)
  peer http://127.0.0.1:8080: current (answered 1796239454)
  freshness: newest pull 0s ago; principal's newest now 6s ago (verifier clock)
```

| Flag               | Description                                                                       |
| ------------------ | --------------------------------------------------------------------------------- |
| `--peer`           | Peer base URL to ask (repeatable)                                                 |
| `--anchor`         | Trust anchor, labelled: the genesis key or genesis commit id (never the PG alone) |
| `--choices`        | TOML file with `anchor`, `peers` and `freshness_secs`; flags win                  |
| `--freshness-secs` | View age beyond which the answer reports the view as stale                        |

An answer of Active means no fork was seen among the peers that answered, not
that none exists. A single peer cannot show a fork that peer does not hold, so
name more than one.

### Peers are pinned on first use

`verify`, `watch`, `audit`, `fetch` and `push` pin each peer the first time it
answers: the CLI asks the peer's `/server` which principal it is, checks the
answer is signed by a key of that principal's own chain, and records the
principal's genesis under the peer's URL in the store. From then on that URL
must answer as the same principal. Rotating the peer's signing key changes
nothing, because the pin is the genesis.

A peer with no signing key has no principal to pin and is refused. A URL that
later answers as a different principal fails with an identity-changed error
naming the pinned and the offered principal, and nothing is taken from it; the
CLI never re-pins on its own. If you know the new principal is the one you
mean, forget the old pin and the next run pins the peer anew:

```bash
cyphr unpin --peer http://127.0.0.1:8080
```

`unpin` forgets only the URL's pin. The positions held for the principals the
peer served stay. Several processes that share one store share its pins and
the revokes it has noted; a revoke one of them notes reaches another at its
next refresh.

### `cyphr resync`

Resolve a fork by a proof of possession of the local tip (SPEC 15.8 item 2).
It signs a `resync/create` over this store's tip with a key of the identity
that is active there, and sends it with the local commits the peer may lack. No
commit is made.

```bash
cyphr resync --identity <pg> --peer http://127.0.0.1:8080
```

### `cyphr recover`

Choose which branch head to trust for a principal in Error. A last resort: the
choice is local and revisable, is never stored with commits or sent to a peer,
and `verify` still reports Error. `--clear` drops the choice.

```bash
cyphr recover --identity <pg> --head <commit-id> --reason "owner confirmed"
```

### `cyphr gossip export` and `gossip import`

Carry what this client verified to another client with no peer in between.
`export` writes the verified record, the other branch of each fork held and the
naked revokes held to a bundle file; `import` replays a bundle as if each chain
in it were a peer, so nothing in it is believed except by replay.

```bash
cyphr gossip export --identity <pg> --file bundle.json
cyphr gossip import --identity <pg> --file bundle.json
```

### `cyphr login`

Sign in to a service (SPEC 17.2). Signs `{alg, now, pg, tmb, typ}` with a key
of the identity, for the service named by `--audience`:

```bash
cyphr login --identity <pg> --signer <tmb> --audience example.com --peer http://127.0.0.1:8080
# Signed in to http://127.0.0.1:8080 as audience example.com
#   token: {"pay":{...},"sig":"..."}
```

The default is challenge-response: with `--peer`, `login` fetches a challenge
from that server and answers it, and a challenge works once. Without `--peer`,
`--challenge FILE` answers a challenge the service signed. `--timestamp` signs
the clock's time instead, for a service that accepts one: it needs no
round trip, but the signed login can be replayed by anyone who captures it
until the service's window (60 seconds on a Cyphr server) closes.

`--peer` posts the login to a Cyphr server's `/auth/login` and prints the
bearer token it issues. `--sign-only` prints the signed login instead, for any
other service to take. `--channel-hash` signs the handshake hash of an
authenticated channel into the login. To sign out, delete the token.

The principal's PG and the key's thumbprint are the same at every service, so
two services can correlate one person's accounts.

## Walkthrough

A complete session creating an identity, adding a key, and verifying. It needs
`jq` to carry the identifiers between steps.

```bash
# Create an identity and publish its genesis commit
PG=$(cyphr --format json init --genesis-commit | jq -r .pg)

# Generate a second key
PHONE=$(cyphr --format json key generate --tag phone | jq -r .tmb)

# Add the second key to the identity, signed by the genesis key
cyphr key add --identity "$PG" --key "$PHONE" --signer "$PG"

# Inspect the updated state
cyphr inspect --identity "$PG"

# Verify integrity
cyphr tx verify --identity "$PG"
```

To publish it to a keyed server and have a second store verify it, start the
server (`cyphr-server key generate --out ./signing-key.json`, then
`cyphr-server init --data-dir ./srv --signing-key-path ./signing-key.json` to
create its principal once, then `cyphr-server serve --listen 127.0.0.1:8080 --data-dir ./srv --signing-key-path
./signing-key.json --audience login.example.com`) and run, in an empty
directory for the second store:

```bash
cyphr push --identity "$PG" --peer http://127.0.0.1:8080
mkdir other && cd other
cyphr fetch --identity "$PG" --peer http://127.0.0.1:8080
cyphr verify --identity "$PG" --peer http://127.0.0.1:8080
cyphr unpin --peer http://127.0.0.1:8080
```

## Output Formats

All commands support `--format json` for machine consumption:

```bash
cyphr --format json inspect --identity <pg>
```

```json
{
  "pr": "SHA-256:ocjme6wOZieVX1gxQdhtrWmjXWmRbZAu2fQjK_VPVyE",
  "pg": "SHA-256:5HSWa4GHnC7lMdWm_yMHcQcu48vdFAPXfxYlh6S9ohE",
  "kr": "SHA-256:OwiVuCvS9ekm3t5UxcO0GZiQjm56fvyWwQ6oO2k-5YI",
  "ar": "SHA-256:OwiVuCvS9ekm3t5UxcO0GZiQjm56fvyWwQ6oO2k-5YI",
  "active_keys": [...],
  "commit_count": 2,
  "tip": "SHA-256:14JHnJVvd8U4pSAhRhavNFZlTdAL8vMXJb-EhRRbvSc"
}
```

With `--format json`, an error is one JSON object on the last line of standard
error: `{"error": {"kind": "...", "message": "..."}}`.
