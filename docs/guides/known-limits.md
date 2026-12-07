# Known limits

What the Cyphr implementation does not guarantee, written for the people
who run a server, build a client, or rely on what either one tells them.
Each limit says what the system does, what it does not promise, and what
to do about it. This is a reference: it describes the code as built, and
where the code and the specification differ it says so.

Section numbers refer to the specification at the spec author's branch tip
([`be0663f`](https://github.com/Cyphrme/Cyphr/blob/be0663f58086ac20131cc16a14944cf96c025609/SPEC.md)).
The in-tree `SPEC.md` is not the reference for them.

## What is implemented

The implementation covers feature Levels 1 to 4: a static key, key
replacement, multi-key commits, and arbitrary data (`Level` in
`rs/cyphr/src/principal/mod.rs` stops at `L4`). Levels 5 (rules) and 6
(VM) do not exist. A principal can embed another principal and accept its
keys; two corners of that are refused, listed under "Embedded principals".

## Time and revocation

A revoke stops a key from now on. It does not reach back.

- **The cutoff is the receiving node's own clock.** A server, and a
  verifier that follows a peer, cut a revoked key off at the moment that
  node first received the revoke, never at the revoke's `now` or `rvk`
  (SPEC 14.12; forge #203). From then on a message the key signs is
  refused if its own `now` is at or after the cutoff. That holds for a
  revoke sent alone and for one a commit carries: a key revoked inside a
  commit has the cutoff of that commit's receipt, on every branch of the
  principal, and its data actions follow the same cutoff. A later revoke
  of the same key changes nothing.
- **A held commit is never re-judged.** A commit the node already holds
  stays, whatever a later revoke says. A thief's commit that was accepted
  before the revoke arrived stays counted.
- **Backdating is not prevented.** The holder of a compromised key picks
  the `now` of what it signs. A commit's `now` may not be earlier than the
  latest `now` on the line it extends (`TimestampPast`), and may not be
  more than 360 seconds ahead of the verifier's clock, but inside that
  range a thief can date a commit below the cutoff and have it accepted.
  A commit on a rival line is held to the floor of its own line, not to
  later commits on another line. The remedy the
  specification gives is recovery, not prevention: the owner removes the
  key and mutates the principal forward (SPEC 6.4, 14.12). A server also
  records when it first saw each commit, so a backdated commit shows a gap
  between its `now` and its first-seen time: the spec author's answer is
  that backdating "should be obvious to a durable network of witnesses"
  (forge #203).
- **Nodes can disagree about a late revoke.** Two nodes receive a revoke
  at different times. A message the dead key signed, dated between the two
  receipt times, is accepted by one and refused by the other, and nothing
  re-joins them (forge #203). A node that learns the revoke late, by
  relay, a later sync or as a verifier, judges by its own receipt time, so
  a commit the key made before that node learned of the revoke counts
  there. Convergence is guaranteed only for a revoked key being introduced
  to a principal, which is never refused.
- **Processes sharing one verifier store learn a revoke at their next
  refresh.** Verifiers that share a store each keep accepting a key until
  their own next refresh reloads the store's cutoffs, so a freshly revoked
  key is still accepted by the others for up to one refresh interval.
- **A wrong clock is permanent.** A verifier fixes a key's cutoff at its
  own clock on the first revoke it accepts for that key
  (`PeerChain::observe_naked_revoke`). A wrong clock at that moment sets
  the cutoff for good. Run NTP on every server and verifier.
- **A timestamp login can be replayed inside its window.** A login that
  names no challenge (`cyphr login --timestamp`) is accepted if its `now`
  is within 60 seconds of the receiving clock. Neither `cyphr-server` nor
  a relying party built on `cyphr_net::RelyingParty` keeps a record of such
  logins, so anyone who captures one can present it again until the window
  closes. A login that answers a challenge is single-use and is the
  default: the challenge is spent in the verifier's store, so the spend
  survives a restart. Prefer challenge-response wherever replay matters.
- **A party that rewrites its own store can forget a fork.** A fork is
  evident only when there is data from both sides. A relying party keeps
  the evidence it saw in its store so an honest restart does not lose it;
  whoever can rewrite that store can erase it, and the fork is seen again
  only when a peer serves both sides.
- **Data actions are judged at their own `now`.** An action counts if its
  signer was authorized at the action's `now` in the key history (SPEC
  6.2, 6.5). A key that can remove another key K2 dates the removal, so
  K2's later-dated actions that were already accepted stop counting when
  the data is read. A peer can also withhold actions undetectably: an
  action-only push forms no commit, so no signed root commits to an
  action until a later `ds/create` includes it (SPEC 4.8.2).

What to do: treat a revoke as the start of recovery. Remove the key with a
commit, check the commits dated near the revoke, and keep your servers'
clocks correct.

## Forks

- **A fork can split witnesses, each reporting Active.** Two branches fork
  at position n, and at n+1 each removes the other's key. Each witness
  accepts the removal on the branch it saw first and treats the other
  branch as signed by a removed key, so witnesses holding different
  branches each report Active and nobody is in Error (forge #203). Counting
  both removals as a fork instead would let the holder of an old, deleted
  key put a principal in Error at will, because nothing in the record says
  who holds a key. The specification does not yet say which reading is
  intended.
- **A deleted key can still fork the principal.** The owner removes a lost
  key K at position d. Whoever holds K can later sign a different commit
  at d, because K was active just before d. That is a real fork and the
  principal enters Error. A revoke of K must be signed by K, which the
  owner no longer holds, and K is already deleted, so no commit
  records an exit at Levels 1 to 4. The exit is the recovery strategy (SPEC 14), outside
  the chain (forge #203).
- **A thief's lead survives the owner extending.** While only the
  thief's branch is extended, it is the branch every holder follows, and
  the thief can extend it with a deletion of the owner's key. Once the
  owner extends the other branch too, both are extended and the principal
  is in Error (`assessment`, `rs/cyphr/src/fork.rs`), but the thief is not
  out: a proof of possession signed by a key active at the thief's tip
  settles the fork for the thief's branch, and the principal stays there
  until a proof from the owner's side puts it in Error for good (see "A
  stolen or old key can take a principal over with a proof" below). The
  specification calls this the fork-resolution race (SPEC 15.8: the
  abandoned branch is permanently invalid).
- **A fork resolves by a commit or by a proof of possession.** A commit
  resolves a fork only by extending exactly one of its branches. A
  `resync/create` proof of possession (SPEC 15.8 item 2) is a coz signed
  outside any commit by one key active at the tip it asserts, with `now`
  required; `cyphr resync` signs and sends one. At a contest the walk
  follows the one child whose subtree holds an asserted tip, whatever is
  extended elsewhere. Proofs into two children leave the principal in
  Error for good, and only recovery ends it. A proof at or below the fork
  point changes nothing (`assessment`, `rs/cyphr/src/fork.rs`;
  `rs/cyphr/src/resync.rs`).
- **A fork with both branches extended locks until resolved.** Height
  does not decide it: the taller branch does not win, and a new commit on
  either branch leaves the principal in Error, because the walk still
  finds two extended branches (`assessment`, `rs/cyphr/src/fork.rs`). Holders of the
  same commits reach the same verdict. A proof of possession settles it.
- **A fork settled by a commit can re-open.** The verdict is a function
  of the commits held, so a fork the principal settled by extending one
  branch is Error again when anyone holding a key that was active at the
  parting point extends the abandoned branch. A stale offline device that
  wakes up and signs on the old branch does this without any attacker.
  Pinned by `one_extended_selects_and_the_other_extended_reopens`
  (`rs/cyphr/tests/fork_rule.rs`) and
  `one_extension_resolves_and_the_abandoned_branch_reopens_it`
  (`rs/cyphr-storage/tests/fork_rule.rs`). A fork settled by a proof
  of possession does not re-open this way.
- **A stolen or old key can take a principal over with a proof.** A key
  active at a branch's tip can sign a proof for its own branch, and every
  holder follows it. The owner answers with a proof for theirs, which
  leaves the principal in Error for good. Recovery, including social
  means, is the answer; the protocol does not try to make fork
  resolution foolproof at this layer.
- **A key the principal has lost can still refuse a relying party for
  good.** A relying party keeps each proof that speaks by its root and
  signer, within a fixed budget, and refuses sign-in when a proof that
  bears on a fork does not fit. A proof signed by a key active at the
  fork point speaks even when the principal has since removed that key
  (forge #203, "Which state's key set a proof signer must be active in").
  A holder of such keys can sign enough proofs on different roots to fill
  the budget, and the refusal stands. A proof that fails to verify, or
  names a root the relying party does not hold, or that cannot speak, is
  dropped and never counts. A proof that names a held rival commit whose
  signer the relying party cannot yet read is different: it is kept
  unplaced, one per root and signer, and counts toward the cap of 64
  (`PROOFS_KEPT`, `rs/cyphr-net/src/relying_party.rs`;
  `Record::asserted` in `rs/cyphr-net/src/gossip/record.rs`). Because it
  cannot be told from a real proof until its line is at hand, a peer can
  fill the cap with unplaced proofs that turn out to be junk, and sign-in
  is refused while any proof remains unplaced.
- **A proof for a root below the lowest rival is not stored.** A relying
  party writes a proof to its store only when the proof's root is a held
  rival commit or a chain commit at or above the lowest rival
  (`keep_proofs_in_store`, `rs/cyphr-net/src/relying_party.rs`). A proof
  for a root below that is judged in the refresh that serves it and is
  not kept, so what the relying party knows of it lasts only while the
  peers keep re-serving it.
- **A peer can make a relying party verify many signatures per refresh.**
  A peer's answer is read up to 64 MiB (`MAX_RESPONSE_BYTES`,
  `rs/cyphr-net/src/http.rs`), and the relying party checks the signature
  of each proof in it that names a held root and a key it can read, with
  no count limit beyond the size of the answer
  (`Record::asserted`, `rs/cyphr-net/src/gossip/record.rs`). Each refresh
  asks every peer again, so a hostile peer can cost CPU time up to that
  size on every refresh.
- **A proof's revoke check uses the signer's own `now`.** Like a commit
  (see the backdating limit above), a proof signed by a revoked key is
  refused only if its `now` is at or after the receipt time of the
  revoke, so a holder of a revoked key can date a proof before it.
- **A refused proof can leave part of its line kept.** A proof arrives
  with the commits from a held commit up to its tip. If the proof is
  refused, the commits of that line already kept stay as branch commits
  within the retention caps (`submit_resync`,
  `rs/cyphr-storage/src/engine/resync.rs`).
- **Gossip can lag on a proof.** A server that holds the branch a peer's
  proof selects, and sees the same heads, does not fetch that proof in a
  quiet round; it arrives from the sender or a later full round
  (`rs/cyphr-server/src/gossip.rs`, module note).
- **A principal in Error costs a full gossip round every tick.** A proof
  moves no head, so a server never treats a principal it reads in Error,
  or that a peer reads in Error, as idle (`idle_keys`,
  `rs/cyphr-server/src/gossip.rs`).
- **A junk proof can block sign-in.** A relying party refuses sign-in
  while any served proof names a held branch commit it cannot verify, so
  a peer serving such proofs blocks sign-in for as long as it serves them
  (`refusal_over`, `rs/cyphr-net/src/relying_party.rs`).
- **Any once-active key can backdate a commit to re-open or lock a
  principal.** A commit signed by a revoked key is refused only if
  its own `now` is at or after the server's receipt time of the revoke
  (`dead_key_in`, `rs/cyphr-storage/src/engine/death.rs`), so a holder of a key that was ever active can date a commit
  before that cutoff, extend an abandoned branch, and put the principal back
  in Error. This is a liveness cost, not a forged history, and it is a
  known limit until the spec author rules on timestamp monotonicity.
- **The CLI sends a fork only when told to.** When a peer's tip is not in
  the local history, `cyphr push` refuses and prints where the two
  histories part. `cyphr push --assert-local` sends the local commits
  after the parting point as a fork, whatever their number; a lone commit
  over a peer's tip can move the peer to Error without settling anything
  (`push` in `rs/cyphr-cli/src/commands/network.rs`). If the local
  history is only behind the peer's tip, `push` refuses as stale and asks
  for a `fetch` first.
- **An Active verdict means no fork was seen, not that none exists.** The
  verdict covers the peers that answered. A peer that serves one head is
  not asked for fork evidence (`rs/cyphr-net/src/sync.rs` asks only when a peer reports
  more than one head), and branch heads are hints, never proof. A peer
  can also bury genuine evidence under junk: a verifier reads at most 32
  evidence items per peer per pull, before checking them.
- **A witness does not check that entries past the cap chain.** A witness
  binds an attested head to the branch that names it, and checks that the
  entries of that branch it holds each extend the one before. Entries
  past the retention cap are not held; the witness accepts them only if
  the authority's cap refused them (`BranchLimit` or `Errored`), and does
  not check that they chain to each other, because a commit's `pre` is
  bound only inside its own arrow (`head_is_bound`,
  `rs/cyphr-server/src/gossip.rs`). The witness's own standing and fork
  point do not depend on those entries.
- **Retained rivals are capped.** An engine keeps at most 16 rival
  lines per principal and 2 lines per signing key, and a line holds at
  most 2 commits (`BRANCH_LIMIT`, `BRANCH_PER_KEY`, `BRANCH_DEPTH`,
  `rs/cyphr-storage/src/engine/branches.rs`; the check is `has_slot`). An offer past a cap is refused and not retained, with a `409`
  of kind `branch_limit` while the principal is Active and a `423` of kind
  `errored` while it is in Error. A refused offer, alone or as a root with
  its extension, is retained anyway when it changes the principal's
  standing or its fork point, so a thief who adds keys cannot keep out a
  commit that matters. What the store keeps by offer is bounded by
  32 + 2h commits, h the principal's chain length. That bound is argued
  from the rule that a cap never refuses an offer that would change
  the principal's standing or fork point, and tested on small generated histories
  (`retained_commits_stay_within_the_bound`,
  `rs/cyphr-storage/tests/rule_x.rs`), not proved.
  A storage fault between the two writes of an offered pair can leave the
  root kept without its extension; offering the pair again heals it. A relying party that
  cannot record a fork refuses sign-in until it is rebuilt from a fresh
  view.
- **A revoke never ends a fork already held.** It gates later arrivals
  only (SPEC 14.12), so a thief's commit held before the revoke stays
  counted. The owner exits by extending exactly one branch, where that settles
  the fork, or by recovery.

## Embedded principals

A principal can embed another and accept its keys (SPEC 10). Embedding is
transitive: a key of C signs for A through B when A embeds B and B embeds
C, each hop judged at the tip its holder has of that member. There is no
depth limit; a cycle is cut at the point where it closes (SPEC 10.3), so
the way back to a principal already on the walk contributes no key. What a
walk may cost is a service's budget: a member the budget does not reach is
reported as unresolved (HTTP 503, retry), never as an unknown key, and
nothing is recorded for it. The engine stores such commits, replays them
against each embedded principal's state as it was at admission, and
rebuilds the same result from blobs. A new commit needs its embedded signer
valid at the tip and at the commit's own `now`; a replay judges at `now`.

A verifier that replays pulled history judges an embedded signer at the
commit's `now` only. So a key an embedded member has since removed can sign
a commit backdated into its old window, between A's previous commit and
the removal, and the verifier accepts it as it cannot tell it from an
honest early commit. The engine refuses such a new submission (tip and
`now`). This is the known backdating limit, with the spec author.

Refused as an unknown key, by design and under test
(`rs/cyphr-storage/tests/embedded_principals.rs`):

- an embedding created and used in one bundle: the engine follows the Key
  Tree that exists before the bundle is admitted;
- an embedded principal with no commits, unless its genesis state is held;
- a principal that embeds itself (SPEC 10, the "On cyclic imports" paragraph: embedding stops at the point of cycle);
- a member named by its PG alone, on every path (the store and the
  network): a PG names no one chain, so only a PR the member held is
  followed.

The pull step replays a member's own chain without judging a commit of it
signed through a member of its own, so such a chain is held only up to
that commit. It under-grants and fails closed.

A store holding embedded-signed objects is not readable by an earlier
build. Its manifests are version 2; a version 1 manifest is quarantined as
unsupported rather than judged without the hops below the embedded
principal. Do not run an older binary on such a store.

## Storage and rebuild

- **A rebuild can quarantine a record.** A revoke record written by an
  earlier build over the Coz size limit, or in the first record version,
  which carried no receipt time, is quarantined on rebuild and logged. The
  engine then treats that key as alive until the owner posts a fresh
  revoke. Look for `revoke record quarantined on rebuild` after an
  upgrade.
- **A store is not migrated across a rule change.** A chain the current rule
  refuses is refused on replay and its objects are quarantined on rebuild.
  Two such cases exist for stores written by an earlier build: a chain whose
  commit revoked or deleted the principal's last key (the commit transaction
  must now be signed by a key that is still active, so the last key ends only
  by a naked revoke), and a naked-revoke record written with the retired
  `key` field instead of `keys: [{alg, pub}]`. The second leaves the key
  alive in the engine until its holder sends a fresh revoke. Re-create such
  a store and have its principals push again.
- **`--upgrade` on a mistyped store path starts a new store.** A command
  given `--upgrade` creates the store when none exists at `--store`
  (`parse_store_for_commit`, `rs/cyphr-cli/src/commands/common.rs`). With
  a wrong path the identity's keys are still found in the keystore, so the
  command makes a new genesis commit in the empty store, and that can fork
  a principal whose real history was committed elsewhere. The CLI says
  `created a new store at <path>` on stderr, but it prints that before the
  later steps run, so the line appears even when a later step fails and
  the empty store stays behind. Check the path before using `--upgrade`.
- **A failed disk sync stops all writes until restart.** See "Durability"
  in the [operating guide](operating-a-server.md).
- **Reads and writes of one principal queue behind one lock.** The engine
  serializes a principal's reads and writes in one process, and one data
  directory belongs to one process. Nothing coordinates two servers on
  one directory.

- **A refused login can cost one replay.** `POST /auth/login` loads the
  claimed principal before it checks the signature, because the key that
  must have signed is found in that principal's state
  (`rs/cyphr-server/src/auth/login.rs`, `login`). A principal whose state
  the engine keeps costs a lookup. A cold or evicted one costs one replay
  of its history, then is kept. Two bounds apply: the kept-state cache,
  which makes the second refused login for the same principal cheap, and
  the per-IP request limit, which caps how fast one address can ask.
  Many addresses naming many cold principals can still force a replay
  each.

## Promises the system does not keep

These are guarantees a reader might assume. None is provided today.

- **Tip currency.** A signed tip report says what the server holds, not
  that it is current. Nothing binds it to a request, so a genuine report
  can be replayed while the authority advances. A witness syncing from an
  authority cannot tell (forge #152, open on a specification question).
  The `cyphr verify` answer states how old its view is and never claims the
  view is current.
- **Timestamps.** The `now` in a receipt is the server's own clock, which
  no one else attests.
- **Bearer tokens.** A token lives 15 minutes by default (`session_ttl_secs`,
  at most an hour) and cannot be revoked. A
  server grants a login the permissions its service's policy returns, and
  none without one. No Cyphr route requires a token. `POST /push` is authorized by the bundle's own
  signatures, and checks a token only when the request presents one.
- **Unlinkable accounts.** A principal's PG and each key's `tmb` are the
  same at every site it signs in to. Two services that compare the
  identifiers they hold can tell that one person has an account at both.
  Sign-on here follows the login design of the specification's author, which
  does not hide the identifier from the service; nothing derives a
  per-service identifier.
- **Key custody.** A key stored by the CLI is software-held and
  unencrypted, and nothing can record how a key is held. See
  [key storage](key-storage.md).
- **Pairing replay.** `cyphr key accept` accepts a signed request whose
  `now` is within a window of the accepting device's clock: 300 seconds by
  default, set with `--window`. The specification leaves the window to the
  verifier (SPEC 17.2, 17.3). Within the window a captured request can be
  replayed after the owner removed the key, and re-adds it if the owner
  runs `accept` again; the request carries no nonce.

## Operator checklist

1. Keep every server and verifier clock correct.
2. Treat a revoke as the start of recovery, not its end.
3. Compare more than one peer before relying on an Active verdict.
4. Restart a server whose log says the record is not durable, after fixing
   the disk.
5. Back up `record/`, and read the log after an upgrade for quarantine
   lines.
