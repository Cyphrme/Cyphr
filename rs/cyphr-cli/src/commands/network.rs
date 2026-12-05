//! Network commands: `push`, `fetch` and `resync`.
//!
//! Peers are untrusted: every commit a peer serves is re-verified by the
//! local engine before it is stored, and `verify` reports what the local, never that the view is
//! current.

use std::sync::Arc;

use base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr::state::TaggedDigest;
use cyphr_net::TipAnswer;
use serde_json::{Value, json};

use super::common::{
    RawCommit, block_on, current_timestamp, load_principal_from_engine, local_genesis,
    parse_or_create_store, parse_store, raw_chain, submit_history,
};
use super::verifier::CliStore;
use crate::keystore::KeyBackend;
use crate::net::{Peer, PeerError, PeerHistory};
use crate::{Cli, Error, Exit, OutputFormat};

/// The `kind` a server gives the refusal of a commit it already holds.
const COZ_REUSE: &str = "coz_reuse";

fn emit(cli: &Cli, value: &Value, table: impl FnOnce()) -> crate::Result<()> {
    match cli.format {
        OutputFormat::Json => outln!("{}", serde_json::to_string_pretty(value)?),
        OutputFormat::Table => table(),
    }
    Ok(())
}

/// The position in `local` of the commit the peer's answer says it holds:
/// its tip, or while it is in Error (SPEC 15.5) the highest of its
/// heads that `local` holds. A commit extending a head resolves the fork
/// while neither branch is extended (SPEC 15.8), so one such head is enough
/// to push from; once both are, the peer refuses it as Errored.
fn held_position(tip: &TipAnswer, local: &[RawCommit]) -> Option<usize> {
    let at = |id: &TaggedDigest| local.iter().position(|c| c.commit_id == id.to_string());
    match tip {
        TipAnswer::Active { commit_id } => at(commit_id),
        TipAnswer::Error { heads, .. } => heads.iter().filter_map(|h| at(&h.commit_id)).max(),
    }
}

/// Whether the peer, after answering 409 to `local[i]`, holds it as a fork
/// participant: it reports Error, with a head that is that commit or one
/// above it. Anything else (an Active tip, an Error without this head, no
/// tip) is the peer refusing it.
fn fork_kept(tip: Option<&TipAnswer>, local: &[RawCommit], i: usize) -> bool {
    tip.is_some_and(|tip| {
        matches!(tip, TipAnswer::Error { .. })
            && held_position(tip, local).is_some_and(|held| held >= i)
    })
}

/// The peer's answer in words, for a refusal.
fn describe(tip: &TipAnswer) -> String {
    match tip {
        TipAnswer::Active { commit_id } => format!("peer tip {commit_id}"),
        TipAnswer::Error { heads, .. } => format!(
            "peer is in Error with heads {}; none of them",
            heads
                .iter()
                .map(|h| h.commit_id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The commit ids of `theirs`, in the algorithm the local ids use. A bundle
/// that does not decode is named `?`, since this only describes a refusal.
fn remote_ids(theirs: &[WireBundle], local: &[RawCommit]) -> Vec<String> {
    let alg = local
        .first()
        .and_then(|c| c.commit_id.parse::<TaggedDigest>().ok())
        .map(|id| id.alg());
    theirs
        .iter()
        .map(|b| {
            alg.and_then(|alg| b.decode().ok()?.commit_id(alg))
                .map_or_else(|| "?".to_owned(), |c| c.to_string())
        })
        .collect()
}

/// Where the local history and the peer's part, and what each holds after
/// it, for the warning a divergence is refused with.
fn divergence_report(local: &[RawCommit], theirs: &[WireBundle], parts: usize) -> String {
    let after = |ids: Vec<String>| ids[parts.min(ids.len())..].join(", ");
    let parting = match parts {
        0 => "before the first commit".to_owned(),
        n => format!("after commit {n} ({})", local[n - 1].commit_id),
    };
    format!(
        "the histories part {parting}; local commits after it: [{}]; peer commits after it: [{}]",
        after(local.iter().map(|c| c.commit_id.clone()).collect()),
        after(remote_ids(theirs, local)),
    )
}

/// `cyphr push`: send the commits the peer lacks, each preceded by the data
/// actions recorded before it (a `ds/create` includes exactly those, SPEC
/// 4.8.2), then the actions recorded after the last commit.
///
/// A peer cannot say which trailing actions it already holds: `GET /tip`
/// carries no data root, and a recorded action moves DR, and so PR, only
/// when a `ds/create` includes it (SPEC 4.8.2), so no tip field changes
/// with one. They are sent again on every push, one request per action; a
/// replayed action is a no-op (SPEC 7.6) and the peer stores it once
/// (content-addressed manifests). Batching them waits on the peer reporting
/// what it holds, which would remove the resend and with it the question.
pub fn push(
    cli: &Cli,
    identity: &PrincipalGenesis,
    peer_url: &str,
    assert_local: bool,
) -> crate::Result<Exit> {
    let store = Arc::new(parse_store(cli)?);
    let verifier = CliStore::new(Arc::clone(&store));
    let keystore = super::common::open_backend(cli)?;
    let principal_id = identity;
    let peer = Peer::new(peer_url, cli.peer_timeout_secs, cli.allow_cleartext)?;
    // Loaded ahead of the async block: loading drives its own runtime.
    let principal = load_principal_from_engine(&store, &keystore, identity)?;

    let pushed = block_on(async {
        let local = raw_chain(&store, principal_id).await?;
        if local.is_empty() {
            return Err(Error::EmptyHistory(identity.to_string()));
        }
        // What the peer holds decides what to send; a tip the local
        // history does not contain means the peer is ahead of, or on a
        // different branch from, this sender: refuse, never overwrite.
        // A tip the local history does not contain is a peer on another
        // branch (a thief's line, say): the sender's own commits are a fork
        // there, and a fork is sent, never refused here, so the principal
        // can answer it. The peer keeps it as a rival, refuses it by its
        // caps, or reads Error; none of that is for this sender to judge.
        let mut forking: Option<String> = None;
        let mut in_error = false;
        let start = match peer.tip(identity).await? {
            None => 0,
            Some(tip) => match held_position(&tip, &local) {
                Some(i) => i + 1,
                None => {
                    // Over the peer's tip: where the histories part decides
                    // what is sent. Local commits past the parting point
                    // are a fork against the peer, which is the user's
                    // choice to make: refused unless `--assert-local`,
                    // which sends them whatever their number.
                    let held = describe(&tip);
                    let theirs = peer.chain(identity, &verifier).await?.commits;
                    let same = |a: &WireBundle, b: &RawCommit| {
                        b.commit_id
                            .parse::<TaggedDigest>()
                            .ok()
                            .and_then(|id| {
                                a.decode().ok()?.commit_id(id.alg()).map(|c| c.to_string())
                            })
                            .is_some_and(|c| c == b.commit_id)
                    };
                    let parts = theirs
                        .iter()
                        .zip(&local)
                        .take_while(|(a, b)| same(a, b))
                        .count();
                    if local.len() == parts {
                        return Err(PeerError::Stale {
                            peer: peer.url().to_owned(),
                            detail: format!(
                                "the local commits are behind {held}, which they do not contain; \
                                 run `fetch`, then repeat the operation"
                            ),
                        }
                        .into());
                    }
                    if !assert_local {
                        return Err(PeerError::Stale {
                            peer: peer.url().to_owned(),
                            detail: format!(
                                "{held} is not in the local history: {}; `fetch --trust-remote` \
                                 resolves toward the peer's line and keeps the local commits, \
                                 `push --assert-local` sends them as a fork",
                                divergence_report(&local, &theirs, parts)
                            ),
                        }
                        .into());
                    }
                    forking = Some(held);
                    parts
                },
            },
        };
        // Actions hold no chain position (SPEC 4.8.1): every one is sent
        // after the commits, and the peer ignores those it holds (7.6).
        let actions = principal
            .actions()
            .map(|a| Ok(serde_json::to_vec(a.raw())?))
            .collect::<crate::Result<Vec<_>>>()?;
        let mut sent_actions = 0usize;
        // The commit a fork's previous answer left unplaced: a root the
        // peer's caps refused alone is offered again with its extension.
        let mut parent: Option<&WireBundle> = None;
        for (i, commit) in local.iter().enumerate().skip(start) {
            let offered_pair = parent.is_some();
            match peer
                .push_commit_with_parent(identity, &commit.bundle, parent.take())
                .await
            {
                Ok(()) => {},
                // A fork over the peer's tip: the commits below the fork are
                // held (COZ_REUSE), and a commit above it is kept as a
                // rival, or refused by the caps or the Error state (409,
                // 423), so the next one goes with this as its `parent`.
                Err(PeerError::Refused { kind, .. })
                    if forking.is_some() && kind.as_deref() == Some(COZ_REUSE) => {},
                // A pair the peer answers 409 is kept as a fork there.
                Err(PeerError::Stale { .. }) if forking.is_some() && offered_pair => {},
                Err(PeerError::Stale { .. }) if forking.is_some() && i + 1 < local.len() => {
                    parent = Some(&commit.bundle);
                },
                // A lone commit over a tip the peer holds, with nothing after
                // it to offer it with. The 409 does not say whether the peer
                // kept it as a fork participant, so its tip says: in Error
                // with this commit among its heads, the fork was taken and the
                // push is done; otherwise the peer did not take it.
                Err(PeerError::Stale { .. }) if forking.is_some() => {
                    if fork_kept(peer.tip(identity).await?.as_ref(), &local, i) {
                        in_error = true;
                        continue;
                    }
                    return Err(PeerError::Stale {
                        peer: peer.url().to_owned(),
                        detail: format!(
                            "{} is not in the local history",
                            forking.as_deref().unwrap_or_default()
                        ),
                    }
                    .into());
                },
                // Over the peer's tip, a peer that turned to Error answers
                // 423 to a root its caps refuse, and the next commit may be
                // the extension that shows the pair. Pushed from a head the
                // peer holds, a 423 is the peer refusing a commit that does
                // not resolve its fork: a failure of this push.
                Err(PeerError::Status { status: 423, .. }) if forking.is_some() => {
                    in_error = true;
                    parent = Some(&commit.bundle);
                },
                // The peer took this commit from another peer (gossip) between
                // the tip read and the send, so it already holds it: the
                // push's goal is met, and the next commits still go.
                Err(PeerError::Refused { kind, .. })
                    if kind.as_deref() == Some(COZ_REUSE)
                        && peer
                            .tip(identity)
                            .await?
                            .and_then(|tip| held_position(&tip, &local))
                            .is_some_and(|held| held >= i) => {},
                Err(e) => return Err(e.into()),
            }
        }
        for blob in actions {
            match peer
                .push_commit(identity, &WireBundle::actions(vec![blob]))
                .await
            {
                Ok(()) => sent_actions += 1,
                // An action is refused while the peer is in Error.
                Err(PeerError::Status { status: 423, .. }) => in_error = true,
                Err(e) => return Err(e.into()),
            }
        }
        Ok::<_, Error>((
            local.len() - start,
            sent_actions,
            local.last().map(|c| c.commit_id.clone()),
            in_error,
        ))
    })??;

    let (count, actions, tip, in_error) = pushed;
    let status = if in_error {
        "peer_in_error"
    } else if count == 0 {
        "up_to_date"
    } else {
        "accepted"
    };
    let out = json!({"identity": identity, "peer": peer_url, "pushed": count,
        "actions": actions, "tip": tip, "status": status});
    emit(cli, &out, || {
        outln!("Push {status}: {count} commit(s), {actions} action(s) sent to {peer_url}");
    })?;
    // A peer left in Error by the push is the verdict of `verify` and
    // `audit`, and ends the process the same way.
    Ok(Exit::from_clean(!in_error))
}

/// Sign a resync proof of possession of `principal`'s tip (SPEC 15.8 item
/// 2): with the key named by `signer`, or else the first keystore key that
/// is active at that tip (a keystore may hold keys whose secret it does
/// not). Returns the signing key's thumbprint, the proof and the tip's PR.
fn sign_resync(
    cli: &Cli,
    keystore: &impl KeyBackend,
    principal: &super::common::CliPrincipal,
    signer: Option<&str>,
) -> crate::Result<(String, super::data::Signed, String)> {
    let candidates: Vec<String> = match signer {
        Some(tmb) => vec![tmb.to_owned()],
        None => keystore
            .list()?
            .into_iter()
            .map(|k| k.tmb)
            .filter(|t| {
                Base64UrlUnpadded::decode_vec(t).is_ok_and(|b| {
                    principal
                        .authorize(&coz::Thumbprint::from_bytes(b), current_timestamp())
                        .is_ok()
                })
            })
            .collect(),
    };
    let tip = principal.pr_tagged()?;
    let now = current_timestamp();
    let typ = format!("{}/cyphr/resync/create", cli.authority);
    let mut last_error = Error::Signing("no keystore key is active at the tip".into());
    for tmb in candidates {
        let attempt = keystore
            .signer(&tmb)
            .map_err(Error::from)
            .and_then(|signer| {
                super::data::sign(&signer, json!({"id": tip, "now": now, "typ": typ}))
            });
        match attempt {
            Ok(proof) => return Ok((tmb, proof, tip)),
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

/// `cyphr resync`: sign a proof of possession of the local tip and send it
/// to the peer with the local commits the peer may lack (SPEC 15.8 item 2).
///
/// What the peer holds decides where the line starts: after the local
/// commit that is its tip, at its fork point while it is in Error, and
/// otherwise where its chain and the local one part. The peer verifies the
/// line and the proof; whether the proof resolves anything is the fork rule
/// over everything it holds.
pub fn resync(
    cli: &Cli,
    identity: &PrincipalGenesis,
    peer_url: &str,
    signer: Option<&str>,
) -> crate::Result<()> {
    let store = Arc::new(parse_store(cli)?);
    let verifier = CliStore::new(Arc::clone(&store));
    let keystore = super::common::open_backend(cli)?;
    let principal_id = identity;
    let peer = Peer::new(peer_url, cli.peer_timeout_secs, cli.allow_cleartext)?;
    // Loaded ahead of the async block: loading drives its own runtime.
    let principal = load_principal_from_engine(&store, &keystore, identity)?;

    let (tmb, proof, tip) = sign_resync(cli, &keystore, &principal, signer)?;

    let (answer, sent) = block_on(async {
        let local = raw_chain(&store, principal_id).await?;
        if local.is_empty() {
            return Err(Error::EmptyHistory(identity.to_string()));
        }
        let start = match peer.tip(identity).await? {
            None => 0,
            Some(TipAnswer::Error { fork_point, .. }) => {
                usize::try_from(fork_point.height).map_or(local.len(), |h| h.min(local.len()))
            },
            Some(tip) => match held_position(&tip, &local) {
                Some(i) => i + 1,
                None => {
                    let theirs = peer.chain(identity, &verifier).await?.commits;
                    let same = |a: &WireBundle, b: &RawCommit| {
                        b.commit_id
                            .parse::<TaggedDigest>()
                            .ok()
                            .and_then(|id| {
                                a.decode().ok()?.commit_id(id.alg()).map(|c| c.to_string())
                            })
                            .is_some_and(|c| c == b.commit_id)
                    };
                    theirs
                        .iter()
                        .zip(&local)
                        .take_while(|(a, b)| same(a, b))
                        .count()
                },
            },
        };
        let line: Vec<WireBundle> = local[start..].iter().map(|c| c.bundle.clone()).collect();
        let answer = peer.post_resync(identity, &proof.wire(), &line).await?;
        Ok::<_, Error>((answer, line.len()))
    })??;

    let out = json!({"identity": identity, "peer": peer_url, "tip": tip, "signer": super::common::labelled_tmb(&keystore, &tmb)?,
        "line": sent, "stored": answer["stored"], "promoted": answer["promoted"]});
    emit(cli, &out, || {
        outln!("Resync of {tip} sent to {peer_url} ({sent} commit(s) of line)");
    })
}

/// `cyphr fetch`: verify and store the peer's commits the local store lacks.
///
/// Local commits that differ from the peer's at some position are a
/// divergence, and which side to trust is the user's choice: without
/// `trust_remote` it is refused and nothing changes; with it, the peer's
/// line is ingested beside the local one and the principal resolves toward
/// it as a resync does ([`trust_peer_line`]). Nothing stored is removed.
pub fn fetch(
    cli: &Cli,
    identity: &PrincipalGenesis,
    peer_url: &str,
    trust_remote: bool,
) -> crate::Result<()> {
    let store = Arc::new(parse_or_create_store(cli)?);
    let verifier = CliStore::new(Arc::clone(&store));
    let keystore = super::common::open_backend(cli)?;
    let principal_id = identity;
    let peer = Peer::new(peer_url, cli.peer_timeout_secs, cli.allow_cleartext)?;

    let (history, local, diverged) = block_on(async {
        let history = peer.chain(identity, &verifier).await?;
        let local = raw_chain(&store, principal_id).await?;
        // A bundle that does not decode is a bad answer, not a rival branch.
        for bundle in &history.commits {
            if let Err(why) = bundle.decode() {
                return Err(PeerError::Malformed {
                    peer: peer.url().to_owned(),
                    reason: why.to_string(),
                }
                .into());
            }
        }
        let diverged = first_divergence(&local, &history.commits);
        Ok::<_, Error>((history, local, diverged))
    })??;
    if let Some(height) = diverged {
        if !trust_remote {
            return Err(PeerError::Diverged {
                peer: peer.url().to_owned(),
                height,
                report: divergence_report(&local, &history.commits, height),
            }
            .into());
        }
        let fetched = trust_peer_line(cli, &store, &keystore, identity, history, height)?;
        let retained = local.len() - height;
        let out = json!({"identity": identity, "peer": peer_url, "fetched": fetched,
            "retained": retained, "promoted": true});
        return emit(cli, &out, || {
            outln!("Fetched {fetched} commit(s) from {peer_url}");
            outln!("Kept {retained} local commit(s) after the parting point as a retained branch");
        });
    }

    let genesis = local_genesis(&keystore, identity)?;
    let PeerHistory {
        commits: theirs,
        actions,
    } = history;
    let fetched = block_on(submit_history(
        &store,
        principal_id,
        genesis,
        &theirs,
        &actions,
        local.len(),
    ))??;

    let out = json!({"identity": identity, "peer": peer_url, "fetched": fetched});
    emit(cli, &out, || {
        outln!("Fetched {fetched} commit(s) from {peer_url}");
    })
}

/// Resolve a divergence toward the peer, on the user's explicit choice
/// (`fetch --trust-remote`): sign a resync proof of possession of the peer's
/// tip and give the engine that proof with the peer's line from the parting
/// point `common` on. The engine keeps the line beside the local one, and
/// makes it the chain where the fork rule over everything held is Active on
/// it, as it does for a proof the peer receives; the displaced local commits
/// stay held as a retained branch (I1), never removed.
///
/// The peer's data actions are recorded with the line. The proof is signed
/// by a keystore key active at the peer's tip, so a device whose keys the
/// peer's line removed cannot take this step. The command fails when the
/// engine does not make the peer's line the chain (a rival proof already
/// held, say), since the device would then still be in Error.
fn trust_peer_line(
    cli: &Cli,
    store: &super::common::CliStorageEngine,
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
    history: PeerHistory,
    common: usize,
) -> crate::Result<usize> {
    let PeerHistory {
        commits: theirs,
        actions,
    } = history;
    // A multi-key principal's identity is its PG, not a keystore key, so
    // its genesis comes from the stored history.
    let genesis = match local_genesis(keystore, identity)? {
        Some(g) => g,
        None => block_on(store.resolve_genesis(identity, &[]))??,
    };
    let remote = block_on(replay_line(&genesis, &theirs))??;
    let (_, proof, _) = sign_resync(cli, keystore, &remote, None)?;
    let wire = proof.wire();
    let parsed = cyphr::resync::parse_resync(&wire)
        .map_err(|e| Error::Signing(format!("the resync proof just signed is unreadable: {e}")))?;
    let envelope = serde_json::to_vec(&wire)?;
    let fetched = theirs.len() - common;
    let receipt = block_on(async {
        let receipt = store
            .submit_resync(identity, &parsed, &envelope, &theirs[common..])
            .await?;
        submit_history(store, identity, Some(genesis), &[], &actions, 0).await?;
        Ok::<_, Error>(receipt)
    })??;
    if !receipt.promoted {
        return Err(Error::InvalidArgument(format!(
            "the peer's line was kept but did not become the chain of {identity} (stored: {}); \
             the principal is still in Error",
            receipt.stored
        )));
    }
    Ok(fetched)
}

/// The principal `line` builds from `genesis`: the peer's chain replayed in
/// memory, so its Principal Root is known before anything is stored.
async fn replay_line(
    genesis: &cyphr_storage::Genesis,
    line: &[WireBundle],
) -> crate::Result<super::common::CliPrincipal> {
    let key = genesis
        .key()
        .ok_or(cyphr_storage::LoadError::NoGenesisKeys)?;
    let mut principal = cyphr::Principal::implicit(key.clone()).await?;
    for bundle in line {
        let decoded = bundle
            .decode()
            .map_err(|e| Error::InvalidArgument(format!("the peer's line does not decode: {e}")))?;
        cyphr::replay::replay_held(&mut principal, &decoded)
            .await
            .map_err(|e| e.source)?;
    }
    Ok(principal)
}

/// What a signature binds in one coz blob: its `pay` with members sorted at
/// every depth (the form `canonical_coz` stores) and its `sig`. Everything
/// else a blob carries (extra top-level members, a key sidecar's `tag` and
/// `now`) is unsigned and dropped at ingest, so it is no part of the
/// commit's identity. A blob without both parts is its own identity.
fn signed_identity(blob: &[u8]) -> Vec<u8> {
    fn sorted(v: Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut members: Vec<_> = m.into_iter().map(|(k, v)| (k, sorted(v))).collect();
                members.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(members.into_iter().collect())
            },
            Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
            other => other,
        }
    }
    let signed = serde_json::from_slice::<Value>(blob).ok().and_then(|v| {
        let pay = v.get("pay")?.clone();
        let sig = v.get("sig")?.clone();
        serde_json::to_vec(&json!([sorted(pay), sig])).ok()
    });
    signed.unwrap_or_else(|| blob.to_vec())
}

/// Whether two commits are the same signed commit, whatever their encoding:
/// the same transaction cozies, grouped the same way (the grouping is a hash
/// input of TR, SPEC 3.7.5). The data actions a bundle carries inline are
/// recorded data, not part of the commit, so a holder that kept them apart
/// still holds the same commit.
fn same_commit(a: &WireBundle, b: &WireBundle) -> bool {
    let shape = |w: &WireBundle| w.txs.iter().map(Vec::len).collect::<Vec<_>>();
    shape(a) == shape(b)
        && a.txs
            .iter()
            .flatten()
            .zip(b.txs.iter().flatten())
            .all(|(x, y)| signed_identity(x) == signed_identity(y))
}

/// Index of the first commit at which `a` and `b` both hold one and differ.
fn first_divergence(a: &[RawCommit], b: &[WireBundle]) -> Option<usize> {
    a.iter()
        .zip(b)
        .position(|(x, y)| !same_commit(&x.bundle, y))
}

#[cfg(test)]
mod tests {
    use cyphr_net::{ReportedForkPoint, ReportedHead};

    use super::*;

    fn digest(b: u8) -> TaggedDigest {
        format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[b; 32]))
            .parse()
            .expect("digest")
    }

    fn local(ids: &[u8]) -> Vec<RawCommit> {
        ids.iter()
            .map(|b| RawCommit {
                commit_id: digest(*b).to_string(),
                bundle: WireBundle::default(),
            })
            .collect()
    }

    fn error(heads: &[u8]) -> TipAnswer {
        TipAnswer::Error {
            fork_point: ReportedForkPoint {
                height: 1,
                pre: None,
            },
            heads: heads
                .iter()
                .map(|b| ReportedHead {
                    commit_id: digest(*b),
                    sequence: 2,
                    held_since: None,
                })
                .collect(),
        }
    }

    /// Backs `push` choosing where to send from: an Active peer's tip is
    /// found by id; for an Error peer (SPEC 15.5), the highest-positioned
    /// head the local history holds, since extending any head is
    /// admitted (SPEC 15.8); and a peer none of whose heads is held gives
    /// nothing to extend. Red if Error's heads are ignored, the lowest is
    /// taken, or an unheld head is found.
    #[test]
    fn push_start_follows_the_peer_tip_or_a_head() {
        let chain = local(&[1, 2, 3, 4]);
        assert_eq!(
            held_position(
                &TipAnswer::Active {
                    commit_id: digest(3)
                },
                &chain
            ),
            Some(2)
        );
        assert_eq!(held_position(&error(&[2, 9, 4]), &chain), Some(3));
        assert_eq!(held_position(&error(&[8, 9]), &chain), None);
        assert!(describe(&error(&[8, 9])).contains("Error"));
    }

    /// Backs `push --assert-local` reporting a lone fork as pushed only when
    /// the peer reports Error with that commit among its heads. Red if the
    /// answer is forced true: an Active tip, an Error that holds only other
    /// heads, and no answer at all each mean the peer kept nothing.
    #[test]
    fn a_fork_is_kept_only_when_the_peer_is_in_error_with_its_head() {
        let chain = local(&[1, 2, 3]);
        assert!(fork_kept(Some(&error(&[3])), &chain, 2));
        assert!(fork_kept(Some(&error(&[9, 3])), &chain, 2));
        assert!(!fork_kept(Some(&error(&[9])), &chain, 2), "another head");
        assert!(
            !fork_kept(Some(&error(&[2])), &chain, 2),
            "below the commit"
        );
        assert!(
            !fork_kept(
                Some(&TipAnswer::Active {
                    commit_id: digest(3)
                }),
                &chain,
                2
            ),
            "an Active peer kept no fork"
        );
        assert!(!fork_kept(None, &chain, 2));
    }
}
