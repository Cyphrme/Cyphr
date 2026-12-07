# Running a Cyphr server

A `cyphr-server` is one binary, one data directory, and an HTTP port. It
stores users' key histories, hands out signed receipts for what it stored,
and answers logins. There is no database to provision, no message broker,
and no clustering: a server is a single process that owns its directory
exclusively and refuses to start if another process already holds it.

What you are actually operating is closer to a git remote than to an
identity provider. Users' clients build their own key histories locally and
push commits; your server validates each commit against the protocol rules,
stores it, and can attest to what it holds. It is not the source of truth
about anyone's identity — it is a witness to it. That distinction sets the
whole operational posture: losing your server does not destroy your users'
identities, but losing your server's own signing key does destroy your
server's identity.

This guide covers standing one up, every knob it has, what it refuses and
why, what to back up, and what it will not tell you that you might expect it
to.

For the routes themselves (parameters, response shapes, status codes), see
the [HTTP API reference](../reference/http-api.md).

## Terms

| Term      | What it is                                                                                           |
| :-------- | :--------------------------------------------------------------------------------------------------- |
| Principal | A user's identity: a chain of commits adding and revoking keys over time. Not a key — a key history. |
| `pr`      | The principal's identifier, derived from its genesis keys.                                           |
| PG        | Principal Genesis. Your server's own stable identifier, derived from its signing key.                |
| Tier      | What the server declares itself to be at `GET /server`: `attestor`, `repository`, or `witness`.      |
| Admission | The gate on a brand-new principal taking up residency. Off by default.                               |
| Fence     | A refuse-only resource limit — rate, body size, commit count. Always on, with defaults.              |
| Death-set | The server-local record of keys declared dead out of band. Durable, global by thumbprint.            |

## Start it

The shortest thing that runs:

```sh
cyphr-server serve --listen 127.0.0.1:3000 --data-dir ./data
```

```
listening on 127.0.0.1:3000
```

That line goes to stdout and everything else goes to stderr, so a supervisor
that wants to know the real port when you asked for `:0` can read it without
parsing logs. The defaults if you pass nothing at all are
`127.0.0.1:3000`, `./data`, pretty logs, and service mode.

This server holds no key. It stores and serves commits, signs nothing, and
declares itself accordingly:

```sh
curl -s http://127.0.0.1:3000/server
```

```json
{
  "v": 1,
  "payload": { "tier": "repository" },
  "statement": { "kind": "unsigned" }
}
```

Give it a key and an audience and it becomes an attestor — a server that
signs receipts for what it stores and issues login tokens. The server's own
principal is created once, by an explicit command, and `serve` only finds it:

```sh
cyphr-server init --data-dir ./data --signing-key-path ./signing-key.json
```

```
created server principal SHA-512:Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9...
```

`init` refuses when a principal in the store already holds the key. Then:

```sh
cyphr-server serve \
  --listen 127.0.0.1:3000 \
  --data-dir ./data \
  --signing-key-path ./signing-key.json \
  --audience login.example.com
```

```
INFO cyphr_server: server principal established pg=SHA-512:Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9...
INFO cyphr_server: server started listen=127.0.0.1:3000
```

The signing key is a JSON file holding a raw keypair, both fields base64url
without padding over raw key bytes:

```json
{
  "v": 1,
  "alg": "Ed25519",
  "pub_key": "y1xCqdKo0nTUHXpOnKOpw44VbKB9lvPmphkVULNnQbw",
  "prv_key": "4jl-rNm5WGFSDHTQM3cHmB5lVVs_eGzYFpmsOddUEno"
}
```

Generate one with the server itself:

```sh
cyphr-server key generate --out ./signing-key.json
```

```
wrote ./signing-key.json
```

It writes an Ed25519 key file readable only by its owner and refuses to
overwrite a file that exists.

A configured-but-broken key path is a startup failure, not a quiet
downgrade to keyless. That is deliberate: a server that silently ran
unkeyed because of a typo would stop issuing logins with no signal.

### Every knob

Configuration merges from four layers, each overriding the one below: CLI
flags, then `CYPHR_*` environment variables, then a TOML file, then compiled
defaults. The TOML file is `./cyphr-server.toml` unless `--config` names
another. A file named with `--config` must exist, or the server refuses to start;
with no `--config`, `./cyphr-server.toml` is read when present and compiled
defaults apply when it is not.

That default is worth respecting: the file is looked up in the working
directory, not beside the binary or the data directory, and a stray
`cyphr-server.toml` left in a directory you happen to launch from is picked
up silently. It is the fastest way to get a server that behaves nothing like
its command line — the TOML-only settings especially, since no flag can
override them. Pass `--config` explicitly in anything you automate.

| Setting                    | Flag                                            | Environment                      | What it buys                                                                                                                                                                                                                                               |
| :------------------------- | :---------------------------------------------- | :------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `listen`                   | `--listen`                                      | `CYPHR_LISTEN`                   | Bind address. `:0` picks a free port and reports it on stdout.                                                                                                                                                                                             |
| `transport_listen`         | `--transport-listen`                            | `CYPHR_TRANSPORT_LISTEN`         | Bind address for the Noise transport, which authenticates both ends as principals. Off when unset; a keyless server refuses it and keeps serving HTTP.                                                                                                     |
| `data_dir`                 | `--data-dir`                                    | `CYPHR_DATA_DIR`                 | Where every durable store lives. Locked exclusively while running.                                                                                                                                                                                         |
| `signing_key_path`         | `--signing-key-path`                            | `CYPHR_SIGNING_KEY_PATH`         | The key the server signs receipts and tokens with. Absent means keyless.                                                                                                                                                                                   |
| `audience`                 | `--audience`                                    | `CYPHR_AUDIENCE`                 | The name clients must sign into. Absent means logins are refused.                                                                                                                                                                                          |
| `mode`                     | `--mode`                                        | `CYPHR_MODE`                     | `service` (accepts principals' writes; the default) or `witness` (refuses writes, keeps copies and follows its peers).                                                                                                                                     |
| `log_format`               | `--log-format`                                  | `CYPHR_LOG_FORMAT`               | `pretty` for a terminal, `json` for a log pipeline.                                                                                                                                                                                                        |
| `session_ttl_secs`         | `--session-ttl-secs`                            | `CYPHR_SESSION_TTL_SECS`         | Lifetime of a login session's bearer token, in seconds. Default 900 (15 minutes), a value outside `1..=3600` is refused at startup. A session is never extended; the user signs in again.                                                                  |
| `allow_cleartext_upstream` | `--allow-cleartext-upstream`                    | `CYPHR_ALLOW_CLEARTEXT_UPSTREAM` | Lets the server dial a non-loopback upstream (a witness's authority, a gossip peer) over plain `http://`. Off by default, because a tip report or a patch could be rewritten in transit; `https://` and loopback never need it.                            |
| `accept_data_actions`      | —                                               | —                                | Whether the server accepts data actions (SPEC 16: optional and application-specific). On by default. Off, it takes only the chain and refuses a bundle that carries an action with a named error. **TOML only.**                                           |
| `[gossip] peers`           | `--gossip-peer` (repeatable or comma-separated) | `CYPHR_GOSSIP_PEERS`             | The peers to pull from, each a base URL or, in TOML, a `{ url, pg }` table. The `pg` is the peer's server principal, so its signed tip reports are checked against that chain; it is **TOML only**. Empty keeps gossip off. A flag replaces the TOML list. |
| `[gossip] interval_secs`   | `--gossip-interval-secs`                        | `CYPHR_GOSSIP_INTERVAL_SECS`     | Seconds between gossip rounds. Default 60. Every round makes a request per peer, so a short interval costs requests even when nothing changed.                                                                                                             |
| `[gossip] fetch_on_read`   | `--gossip-fetch-on-read`                        | `CYPHR_GOSSIP_FETCH_ON_READ`     | Whether a read of a principal this server does not hold fetches it from the peers. Unset, the mode decides: on for `witness`, off for `service`.                                                                                                           |
| `[admission]`              | —                                               | —                                | The gate on new principals. **TOML only.**                                                                                                                                                                                                                 |
| `[limits]`                 | —                                               | —                                | Rate, body size, commit-count, stored-byte and connection-timeout fences. **TOML only.**                                                                                                                                                                   |

`accept_data_actions`, `[admission]` and `[limits]` have no flag and no
environment variable, and a peer's pinned `pg` is TOML only. If you are
deploying from a unit file or a container spec that only sets environment,
the data-action switch, the admission policy, every limit and peer pinning are unreachable — you need a config
file on disk. A full one:

```toml
listen = "0.0.0.0:3000"
data_dir = "/var/lib/cyphr"
mode = "service"
log_format = "json"
signing_key_path = "/etc/cyphr/signing-key.json"
audience = "login.example.com"
accept_data_actions = true  # false: the chain only; a bundle carrying an action is refused

[admission]
policy = "invite"
tokens_path = "/var/lib/cyphr/invites.txt"

[limits]
max_body_bytes = 2097152
max_action_bytes = 65536  # per-action size cap (64 KiB); 0 is refused at load
max_embed_visits = 256    # visits one embedded-principal resolution may spend; past it a push is 503
max_embed_located = 16    # embedded principals one gossip round locates and pulls
count_quota = 1000000
# max_stored_bytes = 107374182400  # unset: the free-space floor applies
free_space_recheck_writes = 64  # writes between reads of the disk's free space (default 64)
header_read_timeout_secs = 10
request_timeout_secs = 60
idle_timeout_secs = 120
# max_connections = 4096  # unset by default: cores available times 512
per_ip = { per_second = 100, burst = 200 }
read = { per_second = 100, burst = 200 }
push = { per_second = 50, burst = 100 }
login = { per_second = 50, burst = 100 }
revoke = { per_second = 50, burst = 100 }
```

Two settings are rejected at startup rather than accepted into a broken
server. Each exits 1 before binding a port:

```
configuration error: configuration: invalid value signed int `0`, expected a nonzero u64 for key "default.limits.max_body_bytes" in cyphr-server.toml TOML file
configuration error: configuration: invalid value signed int `0`, expected a nonzero u64 for key "default.limits.count_quota" in cyphr-server.toml TOML file
```

Each of those is a value that would silently brick the server rather than
fail visibly — a zero body cap refuses every request, a zero quota refuses
every principal's first commit. Both fields are nonzero integers, so a zero
fails when the file is read.

A rate bucket of zero is treated differently. It starts, and clamps to the
tightest live bucket instead:

```toml
[limits]
read = { per_second = 0, burst = 0 }
```

```
req1: 404
req2: 429
req3: 429
```

One request gets through and everything after it is refused. The reasoning
is that a misconfigured rate should stay functional-but-strict rather than
refuse service outright — but from an operator's chair a bucket of zero is
indistinguishable from an outage, so do not use it as a way to "disable"
a route.

## Keyed or keyless

The tier at `GET /server` is the honest answer to what the server can do,
and it is worth choosing deliberately rather than by accident.

A **keyless server** (`repository`) stores and serves commits. It accepts
pushes, answers `/tip` and `/patch`, records naked revokes, and enforces
admission and every fence. What it cannot do is vouch: its responses carry
`"statement": {"kind": "unsigned"}`, and login is refused outright:

```sh
curl -s -X POST http://127.0.0.1:3000/auth/challenge
```

```json
{
  "v": 1,
  "payload": {
    "error": "this server runs without a signing identity; login is not offered -- see GET /server for the declared capability tier",
    "now": 1795229456
  },
  "statement": { "kind": "unsigned" }
}
```

`501`, not `500` — a declared capability absence, not a fault. This is a
reasonable thing to run if you want a durable, replicable store of key
history and you are not in the business of authenticating anyone.

A **keyed server** (`attestor`) additionally signs. Its own principal — the
server is an ordinary principal in its own store — is created by `cyphr-server
init`, and `serve` finds it and publishes it:

```sh
curl -s http://127.0.0.1:3000/server | jq .payload
```

```json
{
  "tier": "attestor",
  "pg": "SHA-512:Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9sD_FgGs114dOBu4CXU4GfwIhDJfERsYSITvsWFJqHw",
  "alg": "Ed25519",
  "pub": "ll0VDGrwstQ4m2dKt-wMggEeC-uwAC18anqtPt96l08",
  "tmb": "Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9sD_FgGs114dOBu4CXU4GfwIhDJfERsYSITvsWFJqHw",
  "genesis": {
    "alg": "Ed25519",
    "pub": "ll0VDGrwstQ4m2dKt-wMggEeC-uwAC18anqtPt96l08",
    "tmb": "Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9sD_FgGs114dOBu4CXU4GfwIhDJfERsYSITvsWFJqHw",
    "first_seen": 0
  }
}
```

**`pg` is the number that matters operationally.** It is what clients pin on
first contact and check on every contact after. A client that sees a
different `pg` from the one it pinned is supposed to refuse loudly — it
cannot distinguish a redeployment from an attack. So the `pg` is a promise
you are making, and the rest of this guide's advice about backups exists to
let you keep it.

The `pg` is derived from the signing key. `init` with the same key in a
completely empty data directory produces the same `pg`, which is the
property that makes a rebuild survivable.

**`serve` never creates the server's principal.** It asks the key index which
principal holds the configured key, and when none does it refuses to start,
naming the key's thumbprint, before it binds a port. That is the case after
restoring a backup taken before a key rotation (the store holds the old key,
the key file holds the new one) or starting with the wrong key file. What to
do is the operator's call: fetch the server's newer commits from a peer,
restore the key file that matches the store, or create a new identity
deliberately with `cyphr-server init`. A witness that becomes keyed runs
`init` once, and keeps the principals it already holds.

**The audience is separate from the key and equally required for login.**
Every login signature names the service the user believes they are signing
in to, and the server rejects anything naming something else. A keyed
server with no `--audience` cannot bind a login to a service, so
`POST /auth/challenge` and `POST /auth/login` both answer `501` ("this server
has no configured audience; login is not offered"). Configure both or
neither.

Pick the host your users' clients actually address — `login.example.com`,
not `Example Inc`.

**Login grants the permissions the integrating service decides.** The
server grants a login whatever its login policy returns, and none when the
service supplies no policy. No Cyphr route requires a permission: `POST /push`
is the only route that checks a presented token at all, and only to confirm
it names the principal being written to. Setting `--audience` is a decision
to start issuing tokens, not a decision about what those tokens will be
trusted to do.

## What lives in the data directory

After a keyed server has run once:

```
data/
├── record/            what the server was told; irrecoverable if lost
│   └── blobs/              the commits themselves, each principal's chain
│                           (including its EML commit-tree keyspaces --
│                           record data, not a derived projection), the
│                           spent invite tokens, and the key death-set
└── index/             what the server works out, rebuildable from record/
```

`blobs/` is one embedded database. The `record/` / `index/` split decides
your backup policy: everything under `record/` is irrecoverable if lost, and
`index/` is the only directory you may ever `rm -rf`. The server's own
identity is not a file in the data directory. Its principal is an ordinary
chain in `record/blobs/`, and the server finds it at boot by asking the key
index which principal has the signing key active (see "The server's own
principal" below).

| Path            | Rebuildable?          | Lose it and…                                                                                                                 |
| :-------------- | :-------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| `record/blobs/` | No — this is the data | Every principal you host is gone, every key declared dead comes back to life, and every spent invite token becomes reusable. |
| `index/`        | Yes, from `record/`   | Nothing. The server rebuilds it from `record/blobs/` at the next start, or you run `rebuild-index`.                          |

**The invite tokens file belongs in your backup plan even though it is not
in this table.** Under `policy = "invite"` it does not have to live inside
the data directory -- the example above uses `./invites.txt` -- and it is
not rebuildable. Lose it and every outstanding, unspent invite is dead. The
spent set is different: it lives in `record/blobs/` and is covered by
`backup`.

**The key death-set lives in `record/blobs/`, not in the index.** A key
declared dead by its holder is not recorded on anyone's chain — a naked revoke
mutates no principal — so the engine keeps it in the record store, where a
rebuild re-verifies it rather than discarding it. Delete the index outright and
rebuild it, and a key revoked beforehand is still refused afterward.

```sh
rm -rf data/index
cyphr-server rebuild-index --data-dir ./data
```

```
INFO cyphr_server: Starting total index rebuild in ./data
INFO cyphr_server: Index rebuild completed successfully
```

```sh
curl -s -X POST http://127.0.0.1:3000/push -H 'content-type: application/json' -d @commit.json
```

```json
{
  "v": 1,
  "payload": { "error": "push signing key was revoked", "now": 1795229826 },
  "statement": { "kind": "unsigned" }
}
```

**The server's own principal.** On a keyed boot the server heals the
index from `record/blobs/`, then asks the key index which principal has the
signing key active and closing its commits. If one does, that is the server's
principal and its `pg` is unchanged across boots and rotations. If none ever
did, the store is fresh and the server creates a genesis chain for the key and
logs `server principal established pg=…`. There is no separate file to lose
or rebuild: the principal is recoverable from `record/blobs/` and the signing
key alone.

Two refusals protect that lookup. Start the server with a key that some
principal introduced but none has active (the key was rotated out and the
key file is stale) and it exits with:

```
ERROR cyphr_server: server exited with error error=the configured signing key is not an active key of the server principal's chain
```

Start it with a key active in more than one principal and it exits naming
them (`the signing key is active in more than one principal: …`), because it
cannot tell which is its own. A key merely listed in someone else's chain does
not count; only a principal the key has signed a commit of can be the
server's.

A blobs-only restore needs no extra step: start the server, or run
`rebuild-index` first if you want to inspect the index before serving.

**Back up the signing key somewhere other than the data directory.** It is
the only irreplaceable thing you hold: with it and an empty disk you can
rebuild a server that clients still recognize, and without it you cannot,
no matter how complete your `record/blobs/` backup is.

The store is locked exclusively while the server runs, so a file-level
copy of a live directory is a copy of a moving target. A second process
pointed at the same directory refuses to start, and so does every offline
command below:

```
ERROR cyphr_server: server exited with error error=FjallError: Locked
```

Four commands work on the data directory of a **stopped** server:

- `cyphr-server backup <dest>` copies `record/` to a directory that does not
  exist yet. It leaves `index/` behind, since that is derived, and it never
  copies the signing key; it refuses a key that sits inside the tree it
  would copy. The copy is verified against the store (commit counts and key
  death records) and fsynced before the command reports.
- `cyphr-server restore <from>` replaces `record/` with a backup written by
  `backup`, and reports the window of commits the restored store lost. The
  principals re-push to fill it. The record it replaced stays beside it as
  `record.pre-restore`. Keys the replaced store had recorded as revoked
  stay revoked: their death records are carried into the restored store (see
  "The key death-set" below), and the report names them.
- `cyphr-server verify-all` replays every stored chain from the blob store,
  exits non-zero and names each chain that fails, and rebuilds the index
  from the replay.
- `cyphr-server unpin <url>` forgets the pin of a gossip peer; see "Peers are
  pinned on first use" below.

`backup`, `verify-all` and `unpin` refuse a `--data-dir` that holds
no `record/`, naming the path, and create nothing, so a mistyped path is an
error, not an empty store. `restore` is the one command that creates `record/`:
restoring onto a fresh machine is its purpose.

```sh
cyphr-server backup ./bk1 --data-dir ./data --signing-key-path ./signing-key.json
```

```
backed up 2 principal(s), 3 commit(s) to ./bk1
```

A restore that loses nothing says so; one that loses commits names them. A
restore that carried key death records over adds a line per key
(`death row carried: <thumbprint>`) and does not say "no commits lost":

```sh
cyphr-server restore ./bk1 --data-dir ./data
```

```
restored; lost window: 1 commit(s) across 1 principal(s); the principals re-push to fill it
lost SHA-256:vcrqFuL64ktC1B72RBa8lyjo4MY3-MbnQg3WmVMJ2ao: had 3, restored 2
the replaced record is kept at ./data/record.pre-restore
```

```sh
cyphr-server verify-all --data-dir ./data
```

```
2 principal(s) replayed, 0 failure(s)
```

There is no online backup: all five need the server stopped, so a
consistent backup means stopping it, running `backup`, and starting it
again. Say that out loud when you plan your maintenance window, because it
is the one operation that needs downtime. The invite tokens file is not
inside `record/`, so `backup` does not copy it.

## Rotating the signing key

`rotate-key` replaces the server's signing key without changing its `pg`.
Stop the server first (it takes the same exclusive lock as `rebuild-index`),
then run it with the same data directory and key path you serve with:

```sh
cyphr-server rotate-key --data-dir ./data --signing-key-path ./signing-key.json
```

```
rotated SHA-512:Aq8NJWSDFrFsjmcxQjFAZz5hKv4mtQ3u_RU25jX3Vay9sD_FgGs114dOBu4CXU4GfwIhDJfERsYSITvsWFJqHw to key zqeZIhKfFmPpUKqMilLGpOtcRiBDaifZUVC6ZpaIA89Zev_z715qv6SWDo0EuTRuvWm-vSoZZgr58Acx4ozRSw
```

It generates a new key with the current key's algorithm, extends the
server's own chain with a `key/replace`, and replaces the file at
`signing_key_path` in place. The key stays where it was and in the same
format; nothing new is stored. Clients that follow the chain accept
statements signed by the new key and refuse ones signed by the retired key.
Start the server again to sign with the new key.

The command is safe to interrupt. It writes the new key to
`signing-key.json.next` and syncs it to disk before the chain learns about
it, then renames that file over `signing-key.json` once the chain has
committed. If the process dies in between, the next `serve` (or
`rotate-key`) looks at the leftover `.next` beside the key file: a key the
stored chain has active is moved into place, and one the chain does not
know is deleted. Either way the server boots with the key its chain has
active; you never need to repair the key file by hand.

`<signing-key-path>.next` (here `signing-key.json.next`) is reserved for
this: the server owns it, creates it owner-only (mode 0600), and deletes
or renames it at the next `serve` or `rotate-key`. Do not use that name for
anything else.

`rotate-key` refuses a data directory with no server principal: run
`cyphr-server init` with the key first, then rotate.

Back up the new key file after a rotation. A backup of the retired key no
longer matches the chain. Restoring a store backup taken before a rotation
puts a chain behind the new key file: `serve` then refuses to start, naming
the key, rather than creating a second identity. Restore a backup taken after
the rotation, fetch the newer commits from a peer, or restore the matching key
file.

## Admission: who may create a principal

Admission gates exactly one event — a principal the server has never seen
taking up residency — and nothing else. An already-resident principal
pushing its next commit never touches it. There are two policies.

**`open` is the default, and it means what it says.** No fence is installed
at all. Anyone who can reach the port can create principals without limit,
bounded only by the rate fences and the commit quota. For a public server
this is a decision, not a default to inherit by not thinking about it:
anyone can create principals without limit.

**`invite` hands out single-use tokens.**

```toml
[admission]
policy = "invite"
tokens_path = "./invites.txt"
```

The tokens file must exist before the server starts, and issuing tokens is
what creates it. Issue first:

```sh
cyphr-server --config ./cyphr-server.toml invite new --count 2
```

```
12e94ee48b4fcc9e04e98580775d8614981e5a8dab85550e
422f0073f37631134662bac1b42886004925691c06a129aa
```

Those are the tokens to distribute. What lands in the file is their hashes,
one per line, each labelled with its algorithm (`SHA-256:` and the base64url
digest) — the server never stores a token it could leak. A line that is not
in that form, a bare hex digest included, stops the server at startup:

```
SHA-256:4Gpl1oQ2stY8qPZsOtxsHhoMpWDPBDjg01oRN1a6t-U
SHA-256:iT8tQOkOVZYAUwIv-cxLPYOKSXMTBxw-zRyHn9RDAdA
```

Start the server before the file exists and it exits:

```
ERROR cyphr_server: server exited with error error=reading invite tokens file ./invites.txt: No such file or directory (os error 2)
```

A client presents its token in a header. Without one:

```sh
curl -s -X POST http://127.0.0.1:3000/push -H 'content-type: application/json' -d @push.json
```

```json
{
  "v": 1,
  "payload": { "error": "admission required", "policy": "invite" },
  "statement": { "kind": "unsigned" }
}
```

`403` — the body names the policy so a client knows what it is missing.
With a valid token it is a `201`:

```sh
curl -s -X POST http://127.0.0.1:3000/push \
  -H 'content-type: application/json' \
  -H 'X-Cyphr-Invite: 12e94ee48b4fcc9e04e98580775d8614981e5a8dab85550e' \
  -d @push.json
```

Three behaviors are worth knowing before you hand tokens to users. Single
use is enforced durably — the same token on a second, different principal
is refused, and it is still refused after a restart, because the spent set
lives in `data/record/blobs/`. A token is only spent on success; a push
that fails for a protocol reason refunds it. And once a principal is
resident, its later commits need no token at all, so a token buys a user an
identity, not a subscription.

An `invite` server whose `data/record/` you restore from an older
backup un-spends every token issued since. There is no expiry and no
revocation list; a leaked token is live until someone uses it.

## The fences

Three limits refuse service and never do anything else. They are always
installed, with defaults, so a server with no `[limits]` table is bounded
rather than unlimited. They know nothing about the protocol: they see
request rate, request size, and one number read from storage.

**Rate**, as token buckets. Each bucket refills at `per_second` up to a
`burst` ceiling, and the buckets are independent — a flood of pushes does
not drain the read bucket. Every bucket is keyed on the connection's real
peer address, which a client cannot choose or spoof at the TCP layer:

| Bucket   | Applies to                                 | Default          |
| :------- | :----------------------------------------- | :--------------- |
| `per_ip` | Every request, keyed on peer address       | 100/s, burst 200 |
| `read`   | `GET` routes                               | 100/s, burst 200 |
| `push`   | `POST /push`                               | 50/s, burst 100  |
| `login`  | `POST /auth/login`, `POST /auth/challenge` | 50/s, burst 100  |
| `revoke` | `POST /revoke`                             | 50/s, burst 100  |

```json
{
  "v": 1,
  "payload": { "error": "rate limit exceeded" },
  "statement": { "kind": "unsigned" }
}
```

`429`, with no `Retry-After` and no indication of which bucket fired -- the
`per_second`/`burst` pair above is the only knob either side has; there is
nothing computed for a client to back off against.

There is deliberately no per-principal rate bucket. Keying a rate limit on
the principal named in an unverified push body would let anyone throttle a
victim by naming them in a flood of garbage — the name is attacker-chosen
and unauthenticated at the point a fence would read it. The peer address
cannot be chosen that way, so that is what the write path is keyed on.

Each bucket's own memory is bounded at 100,000 resident keys, evicting the
coldest when full -- and that ceiling is per bucket. There are five buckets
(`per_ip`, `read`, `push`, `login`, `revoke`), each tracking its own set of
addresses, so size for five times that, not one. An evicted key gets a
fresh bucket on its next request, which only ever loosens; a key being
actively hammered is by definition not cold, so a flood of distinct
addresses cannot wash out the limiter entry for the address doing the
flooding.

**Size**, one cap for every route, refused by the fence like this:

```json
{
  "v": 1,
  "payload": { "error": "request body too large", "limit_bytes": 512 },
  "statement": { "kind": "unsigned" }
}
```

`413`, before any handler runs, on both the declared `Content-Length` and
the bytes actually read — a chunked body cannot lie its way past the header
check. The default is 2 MiB. Raise it if your users push large commit
bundles; it is the same number an active admission policy uses when it
buffers a push to peek at the principal id, so there is one cap, not two.

The cap is universal; that body is not. The fence weighs the declared
`Content-Length` on every route and the buffered bytes on `/push`, and both
produce the `limit_bytes` shape above. A chunked request that declares no
`Content-Length` to any route other than `/push` slips past the fence and
is stopped further in, by the framework's own limit, which answers `413`
with an `error` and a `now` and no `limit_bytes` field. Same code, same
cap, one field short. Most clients send `Content-Length`, so this is the
uncommon path — but do not key a client on that field always being there.

**Write quota**, per principal:

```json
{
  "v": 1,
  "payload": {
    "error": "per-principal commit quota exhausted",
    "limit_commits": 1
  },
  "statement": { "kind": "unsigned" }
}
```

`402` — an unusual code, chosen so it is distinguishable from the other
refusals in a log. The unit is one stored write: a commit, or one action
bundle. A commit counts once however many transactions it holds, and a bundle
counts once however many actions it holds. The default is 1,000,000, high
enough to bound runaway growth without touching real use. It reads the
durable count of stored writes, so garbage pushes that store nothing cannot
inflate it. If the store cannot be read, the write is refused with `503`,
never counted as zero. Concurrent pushes from
one principal can overshoot the cap by the in-flight burst; the fence bounds
growth, it does not enforce an exact ceiling.

**None of these refusals appear in the log — at any level.** Five requests
against a server with a burst of one — four of them refused — added zero
lines, and turning `RUST_LOG` up does not add them. A fence builds its
refusal and returns it without ever calling the code underneath, and the
request logging lives underneath. Budget for that when you plan
monitoring; it is covered below.

## TLS and reverse proxies

There is no TLS in the server itself -- no certificate configuration, and
the HTTP listener is a bare `TcpListener`. A real deployment terminates TLS
in front of it, in nginx, Caddy, an ALB, or similar, and forwards plain HTTP
to `cyphr-server`.

The server does not read `X-Forwarded-For` or any other proxy header. Every
bucket in the rate table above is keyed on the connection's peer address,
and behind a proxy that address is the proxy's, not the client's. The
moment TLS terminates in front of it, all five buckets collapse onto that
one address: the default `per_ip` 100/s stops bounding one client and starts
bounding everyone behind the proxy collectively, and the resulting `429`s
are invisible to request logging at any level, as covered above -- no
`RUST_LOG` setting recovers them. Size the fences for the proxy's aggregate
traffic, not for a single client, and count them at the proxy: it is the
one component in front of the server that actually sees the status codes
returned.

**Probes share that bucket.** `GET /healthz` and `GET /metrics` are held by
the per-IP fence alone: they spend no `read` allowance, but they are refused
with `429` once the per-IP bucket for their peer address is empty. A monitor
that reaches the server through the proxy shares the proxy's bucket with every
client, so a flood of ordinary requests can blind it. Nothing exempts a probe
from the per-IP fence, and the server has no setting that names a trusted
proxy; where that matters, watch the proxy's own health check as well.

## Witness mode

A witness is a read-only replica that pulls state from its
peers. It refuses every write itself:

```sh
curl -s -X POST http://127.0.0.1:3001/push -H 'content-type: application/json' -d @push.json
```

```json
{
  "v": 1,
  "payload": {
    "error": "write operations disabled in witness mode",
    "now": 1795229708
  },
  "statement": { "kind": "unsigned" }
}
```

`403` for every `POST`, `PUT`, `PATCH`, and `DELETE`, decided by method
rather than by route, so `/revoke` and `/auth/login` are refused on a
witness too.

Start one by naming its peers:

```sh
cyphr-server serve \
  --listen 127.0.0.1:3001 \
  --data-dir ./witness-data \
  --mode witness \
  --gossip-peer http://127.0.0.1:3000
```

**A witness follows its peers two ways.** The gossip timer (`gossip_interval_secs`,
sixty seconds by default) pulls every principal the witness holds from every
peer, as it does on a service. And a read of a principal the witness does
not hold fetches it from the peers, in order, from genesis, and applies what
verifies before answering (`fetch_on_read`, on by default for a witness and
off for a service; set it in `[gossip]` to override the mode). A principal
the witness already holds is refreshed by the timer, not by the read, so its
answer can be up to one gossip interval old.

Each commit is validated in memory against the ordinary storage rules before
anything is persisted, and each stands on its own: one that fails to decode or
fails verification is skipped, and the fetch moves to the next. That is
deliberate. Aborting the whole response on the first bad entry would make
every genuine entry behind it permanently unreachable.

The consequence is that **a witness can end up partially applied.** Nothing
unverifiable is ever persisted; every commit that lands passed the same
chain checks a direct push would. But the witness can be left short of its
peers' tips, and `GET /tip` serves whatever it holds without saying so.

### Checking a peer's tip reports

By default a peer's answers are taken as the commits they carry, each
verified; the peer is not asked to sign for them. To have the witness check a
peer's signed tip report, name the peer's server principal. Read its PG from
the peer's own discovery endpoint:

```sh
curl -s http://127.0.0.1:3000/server | jq -r .payload.pg
```

and put it beside the URL in the witness's config file (this has no flag and
no environment variable):

```toml
mode = "witness"

[gossip]
peers = [{ url = "http://127.0.0.1:3000", pg = "SHA-512:..." }]
```

The witness now fetches that server principal's chain from the peer, like
any other principal, and accepts a tip report only if it is signed by a key
active in that chain and names the principal asked about. It then checks that
the tip it holds after applying what verified is the one the report attests.
Until the chain is held, or if the signing key is not in it even after one
more fetch, the peer's answer for that round is refused and nothing from it
is applied. The second check is what catches truncation and substitution;
a signature over the report says nothing about a separate list of entries.
When the tips differ, the witness asks the peer for its branches and
evidence, and keeps what verifies as proof of a fork.

**What a wrong PG looks like from the outside.** Point a witness at the
right peer with the wrong `pg` and reads simply fail to find anything: the
answer is the same `404` a principal that genuinely does not exist gets, and
the real reason is a `WARN` line in the log naming the peer and why it was
refused. A mis-pinned witness therefore looks like an empty one. If you run
witnesses, watch for that warning explicitly; nothing on the wire will tell
you.

**One thing the tip check does not close: replay of a genuine response.** It authenticates the pairing of local state and signed report,
not the report's freshness. A response the peer genuinely signed at a
moment when its tip matched the witness's state matches that state forever,
so an on-path party can keep serving that captured response while the
peer advances, and the witness will keep concluding it is up to date.
Nothing is forged, so no comparison catches it. Closing it needs a freshness
property the channel does not currently provide.

A witness declares itself at `GET /server` and publishes no key material:

```json
{
  "v": 1,
  "payload": { "tier": "witness", "mode": "witness", "now": 1795229708 },
  "statement": { "kind": "unsigned" }
}
```

**Do not give a witness a signing key.** Nothing stops you, and what
happens if you do is worse than either alternative: the witness
bootstraps its own principal, signs the tips it serves —
`"statement": {"kind": "signed"}` — and still answers `GET /server` with
the payload above, because witness mode decides the tier before it looks
at any key. Clients get signatures with no published key to check them
against. Run witnesses keyless and let clients that need a verifiable
receipt ask a keyed peer.

### Peers are pinned on first use

Every gossip peer, on a witness or a service, is pinned the first time it
answers. The server asks the peer's `GET /server` which principal it is,
checks the answer is signed by a key of that principal's own chain, and
records the principal's genesis under the peer's URL. From then on that URL
must answer as the same principal. The pin is the genesis, not a key, so the
peer rotating its signing key changes nothing.

Two consequences follow.

- **A peer must be a keyed server.** A keyless peer's `/server` carries no
  signed statement, so there is no principal to pin: the peer is refused for
  the round, and the log carries an `ERROR` line `gossip: peer refused for the
round` naming the URL and `answered /server without a signed statement`.
- **A changed identity is refused, never re-pinned.** If the URL later
  answers as another principal (a rebuilt peer with a new key file, or a
  different machine behind the same address), every round logs `peer <url> is
not the principal pinned for it: pinned <old pg>, offered <new pg>`, and
  nothing is taken from it. The server does not decide which is right. Decide
  that out of band; if the new principal is the one you mean to follow, stop
  the server and forget the old pin:

  ```sh
  cyphr-server unpin http://127.0.0.1:3000 --data-dir ./data
  ```

  ```
  unpinned http://127.0.0.1:3000
  ```

  The URL must be written exactly as it is configured. The next round pins
  whatever answers there. Unpinning a URL that was never pinned changes
  nothing.

The `cyphr` CLI's verifier (`verify`, `watch`, `audit`) pins peers the same
way, and `cyphr unpin --peer <url>` is its counterpart. Its pins live in the
store it was pointed at, and they and the revokes it has noted are shared by
every process that uses that store. A revoke that one process notes reaches
another at the other's next refresh, when it reloads the store's cutoffs. Until
then the second process still accepts the key, so several processes on one
verifier store each have a deployment window of up to one refresh interval in
which a freshly revoked key is still accepted there.

## The key death-set

Separately from any principal's chain, the server keeps a record of keys
whose holders have declared them compromised. This is the emergency lever:
it does not wait for a commit, does not need the principal's chain, and
takes effect the moment it is accepted.

A client posts a `key/revoke` payload the dying key signed about itself,
plus that key's public bytes so the server can check the signature against
the disclosed material alone:

```sh
curl -s -X POST http://127.0.0.1:3000/revoke \
  -H 'content-type: application/json' -d @revoke.json
```

```json
{
  "v": 1,
  "payload": {
    "revoked_tmb": "-DPfLkyhnJ5cfYtgPQVu_ptno5dtFXWfVBEdyivSduw",
    "recorded": true
  },
  "statement": { "kind": "unsigned" }
}
```

Thereafter that key is refused for everything, in every principal that
holds it:

```json
{
  "v": 1,
  "payload": { "error": "push signing key was revoked", "now": 1795229811 },
  "statement": { "kind": "unsigned" }
}
```

Three properties matter operationally.

**It is global by thumbprint, not scoped to a principal.** One key can be
active in several principals; a death record kills it in all of them. There
is no un-revoke: a restore carries the death records of the store it
replaces into the restored one, so restoring an older backup does not revive
a key.

**It survives anything short of losing the disk.** The record lives in
`data/record/blobs/`, for the reason given in the backup section: it is not
derivable from any chain, so an index rebuild must not be able to erase it.

**It can kill any key, a genesis key included.** The server checks the
revoke against the key it discloses and nothing else, so a principal's
original key, the one a user is most likely to have on a device they lost,
is revoked the same way as a later one, and so is a key no stored
principal holds:

```json
{
  "v": 1,
  "payload": {
    "revoked_tmb": "vcrqFuL64ktC1B72RBa8lyjo4MY3-MbnQg3WmVMJ2ao",
    "recorded": true
  },
  "statement": { "kind": "unsigned" }
}
```

The record is bounded. The death set has a ceiling, `[limits] max_dead_keys`
(1,000,000 by default); once it is full the server still records a revoke
of a key a stored principal holds and answers `507` to the rest.

## Connection timeouts

Three `[limits]` settings bound how long a client may hold a connection
without finishing its work, so a stalled client cannot pin a connection for
ever.

| Setting                    | Default | What it bounds                                                                                                                                                                                                                                          |
| :------------------------- | :------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `header_read_timeout_secs` | 10      | How long a client may take to send a request's headers; past it the connection is dropped.                                                                                                                                                              |
| `request_timeout_secs`     | 60      | How long a whole exchange may take, from the request's first byte to the response's last byte delivered. A handler still running at the limit is answered `408`; a client that drips its request or its read of the response is cut off a second later. |
| `idle_timeout_secs`        | 120     | How long a connection may carry no byte in either direction, a keep-alive between requests included, before it closes.                                                                                                                                  |

Zero is refused at start. They apply to the HTTP listener; the Noise
transport has its own idle timeout.

`[limits] max_connections` caps the connections served at once. Unset, it
is the number of cores available times 512 (as nginx's
`worker_processes auto` times its default 512 `worker_connections`). At the
cap the server stops accepting: a new client waits in the kernel's accept
queue until a connection ends, and is neither refused nor dropped. Zero is
refused at start.

## The storage ceiling

`[limits] max_stored_bytes` bounds what the blob store may hold. Unset, a
write is refused once it would leave less than 10% of the filesystem under
`data_dir` free; free space is re-read every `[limits] free_space_recheck_writes`
writes (64 unless set; zero is refused at start), so the store can overshoot
that line by the blobs that many writes add, plus the index and log growth
beside them, which the count does not include. A shorter interval follows the
disk more closely at the cost of a filesystem query per interval. Set, the figure replaces that
floor, so size it to the disk under `data_dir`. The engine counts the
bytes it finds when it scans the store at start and adds each new blob it
writes. A write past the ceiling is refused with `507` and kind
`storage_full`; one past the floor is refused with `507` and kind
`free_space_floor`, and its message states the free bytes and the floor.
Nothing of a refused write is stored, and reads and the revoke of a held
key still work. The count is approximate under concurrent writes, which can
overshoot it by what they add together. History is never pruned to make
room: storage pressure is relieved by refusing writes.

## What the server tells you

Logs go to stderr as a stream; nothing is written to a file and there is no
rotation to configure. `--log-format json` gives one object per line:

```json
{
  "timestamp": "2026-08-04T19:48:55.735648Z",
  "level": "INFO",
  "fields": { "message": "server started", "listen": "127.0.0.1:4023" },
  "target": "cyphr_server"
}
```

`RUST_LOG` controls filtering and defaults to
`cyphr_server=info,cyphr_storage=info,tower_http=info`. At that default there is no access log
at all — a request that succeeds, a request that 404s, and a request refused
by a fence are equally invisible. Turn requests on explicitly:

```sh
RUST_LOG=cyphr_server=info,tower_http=debug cyphr-server serve …
```

```json
{
  "timestamp": "2026-08-04T19:49:22.013997Z",
  "level": "DEBUG",
  "fields": {
    "message": "finished processing request",
    "latency": "1 ms",
    "status": 404
  },
  "target": "tower_http::trace::on_response",
  "span": {
    "method": "GET",
    "request_id": "f2a6264a-2209-4fc1-a461-c3bc96b91a77",
    "uri": "/tip?pg=nobody",
    "name": "request"
  }
}
```

Every request carries a generated `request_id` through its span, so a
failure and its handler's own log lines join up.

**Two operability endpoints exist.** `GET /healthz` answers `200` with
`{"status":"ok"}` when the record directory accepts a write and no store
has lost a sync, and `503` with
`{"status":"unavailable","error":"storage unavailable"}` when it does not;
the cause goes to the log, not the wire. The write probe is one fixed
one-byte sentinel file, never concurrent, so it detects a vanished or
unwritable directory but not a full disk or failing device. Those surface
later. A full disk most likely shows up as write errors (`500`): a failed
journal write poisons the store before any sync is attempted. A failing
device typically shows up as a failed sync. Once the record, the invite
spent set or the death set fails a sync, that store refuses every write
until restart and `/healthz` answers `503`. `GET /metrics`
is Prometheus text exposition (`text/plain; version=0.0.4`) of fixed
counters, with no label drawn from a request, principal or key:

- `cyphr_requests_total`: every request answered.
- `cyphr_pushes_accepted_total`: pushes answered 2xx.
- `cyphr_gossip_rounds_total`: gossip rounds completed, idle ones included.
- `cyphr_gossip_commits_replayed_total`: commits gossip rounds ran through
  the core. It grows with what gossip pulls, not with how long the server
  runs: an idle server adds rounds and no replays.
- `cyphr_refusals_total{kind="…"}`: requests answered 4xx or 5xx, by a
  closed set of kinds (`bad_request`, `denied`, `not_found`, `conflict`,
  `too_large`, `unprocessable`, `rate_limited`, `server_error`).
- `cyphr_eml_append_failures_total`: accepted commits whose commit-log
  (EML) append failed after the commit was stored. The push still
  succeeded and the next load of that principal repairs the log, so a
  count that keeps rising means the log store is failing even though
  every push answers success.

`/readyz` and `/health` are not routes and return the ordinary `404`:

```json
{
  "v": 1,
  "payload": { "error": "route not found", "now": 1795229935 },
  "statement": { "kind": "unsigned" }
}
```

`GET /server` is the cheapest probe, and the one to use to check the
configuration. It reads memory only, writes nothing,
touches no store, and its `tier` doubles as a check that the server came up
in the configuration you intended — a probe that starts answering
`repository` on a server you deployed as an attestor is telling you that
`signing_key_path` was never _seen_, not that it failed to load: a key file
that exists but is broken takes the whole server down at startup, so a live
server missing its key means the setting itself never reached the process --
the TOML wasn't in the working directory the server started from, or the
environment variable was left unset.

For anything beyond liveness you are counting log lines. The signals worth
extracting, given what is and is not emitted:

- `server principal established` with its `pg`, at every keyed start. A `pg` that changed is the loudest possible alarm — every client that pinned you will refuse.
- `witness sync failed` and `witness sync: patch fetch or verification failed`, which say a witness's last sync did not complete. They do not cover the quieter case: a sync that succeeded with entries skipped, which is `witness sync applied entries` with a non-zero `rejected` at `cyphr_server=debug`. Watch that one too if you care whether a witness is complete, not merely alive.
- `internal engine error` with `record not durable, writes refused until restart` at `error`: the record could not be flushed to disk and the server now refuses every write (see "Durability"). Alert on it; `GET /healthz` also answers `503`.
- `configuration error:` on stderr with exit 1, which is a start that never happened.
- Response status counts from `tower_http=debug`, which covers every status a route handler produces — including a witness's `403` write refusal. It does not cover the fences; see below.

**The fence refusals cannot be logged, and no `RUST_LOG` setting changes
that.** The request tracing wraps the routes; the body-limit, rate-limit,
and admission layers wrap the tracing. A `429`, `413`, or `402` is built
and returned by the fence that caught the request, which never calls the
service beneath it, so the request never reaches the traced span and never
gets a line — not at `debug`, not at `trace`. Admission's `403` is refused
the same way. The one `413` that does get a line is the uncommon
chunked-body case above, which is refused from the handler side rather than
by the fence, so a `413` count scraped from logs undercounts by however
many the fence caught. Setting `RUST_LOG=tower_http=debug` to catch a
rate-limit storm buys you a line for every request that _succeeded_ and not
one for any that was throttled.

Witness mode's `403` is the confusing counter-example: it is refused by a
layer sitting _inside_ the tracing, so it does show up like any other
response. Seeing one `403` in the log is what makes it natural to assume
the `429`s are in there somewhere too. They are not.

The fences are not invisible, though. The `/metrics` counters wrap the
fences too, so `cyphr_refusals_total{kind="rate_limited"}` and
`{kind="too_large"}` count what the fences refused even though no log line
does. Alarm on those, or on the status codes at the reverse proxy in front
of the server; the logs are the wrong place for either.

### Refusals name their kind

A refusal the caller can act on carries a stable `kind` beside the human
`error` message, so a client branches on the kind and never on the text.
An action-only push for a principal with no genesis commit, for example, is
a `422`:

```json
{
  "v": 1,
  "payload": {
    "error": "protocol: genesis incomplete",
    "kind": "genesis_incomplete",
    "now": 1795229960
  },
  "statement": { "kind": "unsigned" }
}
```

(`statement.kind` is the signature slot, not the refusal kind.) The kinds
are `not_found`, `ambiguous`, `invalid_input`, `malformed_blob`,
`malformed_body`, `too_large`, `branch_limit`, `errored`,
`state_mismatch`, `commit_mismatch`, `coz_reuse`,
`genesis_incomplete` and `protocol` (any other protocol refusal). A server
fault carries no `kind`, and neither do refusals built by the fences and
auth layers. The set may grow, so treat an unknown kind as the generic
refusal its status code says.

## Durability

**An accepted write is on disk before the server answers.** For every
push the server stores the commit, appends it to the principal's commit
log, then asks the operating system to flush the record to disk, and only
then writes the index and signs the receipt. A `201`, a signed receipt and
a signed tip report therefore never describe state that a power cut can
erase. This matters because the receipt is evidence a client keeps: a
server that signed over a commit and then lost it would, after restart,
accept a different commit at the same position and sign that too, and the
two signed statements would convict an honest server of equivocation. The
same flush covers a retained rival commit (a fork), a naked revoke and an
action-only push, because the server answers each of them as recorded.
The rule applies in every mode, keyed or not, witness or service.

The cost is one disk flush per accepted commit, about 8 ms on a push that
takes about 40 ms. **Group commit is not implemented:** there is no
setting that batches flushes across pushes, and no setting that turns the
flush off.

**If the flush fails, the server refuses every write until you restart
it.** A failed flush can leave the operating system having dropped the
pages it covered, and a later flush can then succeed over data that is
gone. The server does not trust that success. After the first failure it
answers every write with `500` (`internal storage error`, no `kind`),
whichever principal it names, and logs each refusal at `error` with the
cause (`cyphr_server::error`, which the default `RUST_LOG` shows):

```
ERROR cyphr_server::error: internal engine error error=record not durable, writes refused until restart: <cause>
```

The storage engine also logs `record sync failed; refusing writes until
restart` once, under the `cyphr_storage` target, which the default
`RUST_LOG` shows. Reads keep working. A gossip round that hits the
failure logs `the record is not durable` at `error`. What to do:

1. Treat a rising `cyphr_refusals_total{kind="server_error"}` together
   with that log line as an incident. `GET /healthz` answers `503` as well,
   since it reads the engine's durability state, not only a sentinel
   file.
2. Find the cause (a failing disk, a full device, a lost mount) and fix it.
3. Restart the server. It replays what reached the disk and serves from
   there. A commit whose push was answered `500` may or may not have
   reached the disk; the client learns which by reading `GET /tip` after
   the restart and pushing again if the commit is missing.

Restarting before fixing the cause makes the next write fail the same way.

## Restarting and upgrading

**Stop with SIGINT or SIGTERM — both drain connections.** `Ctrl-C`,
`systemctl stop`, `docker stop`, and a bare `kill` all reach the same path:

```
INFO cyphr_server: shutdown signal received, draining connections
INFO cyphr_server: server stopped
```

A `kill -9` (SIGKILL) still bypasses this — no signal handler can catch
it — but the store is resilient to that hard kill too: a server restarted
after one opens its directory cleanly with no stale lock and no recovery
step. The cost of a hard kill is borne by in-flight requests, not the data.

**Under sustained heavy CPU load, a stop can still take longer than
expected.** The signal is received — logs and OS-level process state both
confirm it — but shutdown has been observed, under heavy oversubscription,
to not complete within a short budget roughly 4 in 100 times, and once
needed a hard kill to clear. The cause is not established, and no one
component — the scheduler, the async runtime, this crate's own shutdown
path — is implicated over another. If a supervised restart hangs past its
usual few seconds, do not assume a stuck request — it may be this. Tracked
as issue #190.

An upgrade is therefore: stop the old process and wait for it to exit,
start the new binary against the same data directory. Nothing is versioned
in a way you configure, and there is no migration command. Because the
directory is locked exclusively, a rolling restart of two processes against
one directory is not possible — the second refuses to start. A blue-green
deployment needs two data directories and a resync, not a shared one.

Two things interact with a restart in ways worth planning for:

- **Login challenges** are in-memory and per-process. A client mid-login when you restart gets `login challenge is unknown, already used, or expired` and needs a fresh challenge. Harmless — clients retry — but it is a burst of login failures at every restart.
- **Invite tokens issued to a running server** go the other way: they do nothing until the next restart. `invite new` durably records the new hashes in the tokens file, but the server reads that file once, at startup, and never rereads it. Hand out a token minted after boot and the holder gets a `403` until you restart. Every invite batch costs a restart.

`rebuild-index` is the maintenance command for a damaged or stale index. It reconstructs
`index/` entirely from `record/blobs/`; use it after restoring a partial
backup, or if lookups start disagreeing with what you know is stored. Stop
the server first — it takes the same exclusive lock, so it cannot run
against a live one.

```sh
cyphr-server rebuild-index --data-dir ./data
```

The server also runs an incremental reindex at every startup, so you rarely
need the total rebuild.

## Capacity

[Performance](../reference/performance.md) gives measured costs per
operation against history length, the network simulation's CPU and wall
time, and the cost of the per-commit disk flush, on one named machine. What
follows is the shape of the problem; plan against the measured numbers
rather than these descriptions.

The costs are not evenly distributed. A push validates every signature in
the bundle, re-derives the principal's roots, and — on a keyed server —
signs a receipt, which is why `push` has the tightest default bucket. A
`/tip` on a keyed server is not free either: it re-derives roots to sign its
attestation and refuses to answer if they disagree with the index. A witness
adds an upstream round-trip to the first read of any principal.

Storage grows with commits and never shrinks. Nothing prunes, compacts on a
schedule, or expires; a principal's history is append-only and the death-set
only ever gains rows. The per-principal `count_quota` is the only ceiling on
any single user's contribution, and at its default of a million commits it
is not a storage plan.

The one hard number the server enforces on itself is the rate limiter's
per-bucket ceiling of 100,000 resident keys -- five buckets, so 500,000
resident keys in the worst case, not 100,000. Memory per principal and disk
per commit are not measured; the performance reference gives what is.

## What is not there yet

Named plainly, because finding these out during an incident is worse than
reading them here:

Limits of the protocol and of the checks around it (revocation timing,
forks, embedded principals, promises the system does not keep) are in
[Known limits](known-limits.md). What follows is specific to running the
server.

- **No replay protection on witness sync.** The authenticated sync channel (see "Checking a peer's tip reports" above) verifies a signed report's pairing with local state, not its freshness — a captured, genuinely-signed response can be replayed by an on-path party while the peer advances, and a witness has no way to tell. Tracked as issue #152, gated on an open specification question about what an attestation asserts about currency.
- **No online key rotation.** `rotate-key` (see "Rotating the signing key") works on a stopped server; there is no endpoint or signal that rotates a running one.
- **No access log by default** (see above to turn one on); counters are `GET /metrics`.
- **No group commit.** Every accepted commit pays its own disk flush (see "Durability"), so a busy server's push rate is bounded by the flush latency of its disk.
- **No online backup.** `backup`, `restore` and `verify-all` need the server stopped; a running server holds the store's lock. A consistent backup means stopping the server.
- **No token revocation and no invite expiry.** A leaked invite token is live until spent; a leaked bearer token is live until it expires, 15 minutes later.
- **No `Retry-After` on a `429`,** and no indication of which bucket refused, so a well-behaved client cannot back off intelligently.
- **No admission or limits configuration outside a TOML file.** Environment-only deployments cannot set them.
- **No Cyphr route requires a permission.** The integrating service supplies the login policy and protects its own routes; `POST /push` checks that a presented token names the principal being written to, and no other Cyphr route requires one.
- **No freshness guarantee on witness sync.** A captured, genuinely-signed upstream response can be replayed indefinitely to hold a witness at a stale state.
- **No coherent keyed witness.** A witness given a signing key signs what it serves while publishing no key to verify those signatures with.
