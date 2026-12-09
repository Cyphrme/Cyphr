//! Fork evidence: locating where a peer's log leaves the record's, proving the rival, and handing
//! a holder the branches it must keep.

use cyphr::Principal;
use cyphr::eml::MemoryStorage;
use cyphr::fork::{Authorship, Held as HeldCommit, Parent};
use cyphr::proof::Root;
use cyphr::replay::CommitWire;
use cyphr::state::TaggedDigest;
use serde_json::Value;

use super::heads::*;
use super::pull::*;
use super::record::*;
use super::verdict::*;
use super::{PinnedPeer, VerifierStore};
use crate::connector::{Connector, Request};
use crate::evidence::{EvidenceFailure, EvidenceItem, verify_fork_items};
use crate::extension::{ExtensionFailure, ExtensionOffer, verify_extension_at};
use crate::patch::{PatchEntry, percent_encode_query_value};

/// Most evidence items read from one peer per pull. A principal with more
/// distinct forks than this is already in `Error`.
pub(super) const MAX_EVIDENCE_ITEMS: usize = 32;

/// What a holder that keeps branches is handed after `report`, in order:
/// each fork's rival, the verified commits extending a rival, then the
/// chain of each peer that forked, past the lowest fork position. A peer
/// on the other side of a fork may have extended its branch or resolved
/// the fork; only its commits past the fork show which.
///
/// Of a forked peer's chain, no more is handed on than the record itself
/// holds from the fork up: one commit past the rival already settles the
/// holder's fork rule (extended, or both extended and so Error), and
/// further commits of the peer's branch are ordinary extensions, verified
/// by the next pull. So what a peer can make the holder submit is bounded
/// by the holder's own chain, however long a chain the peer serves.
///
/// Nothing here is verified past what the pull verified: the holder admits
/// or retains each commit only if it verifies, and refuses what it holds.
pub async fn branch_bundles<C: Connector, S: VerifierStore>(
    record: &Record,
    report: &PullReport,
    peers: &[PinnedPeer<'_, C>],
    pins: &S,
) -> Vec<CommitWire> {
    let mut groups = rivals_with_their_extensions(report);
    let Some(height) = report.forks.iter().map(|f| f.height).min() else {
        return groups.into_iter().flatten().collect();
    };
    let own_past_fork = record
        .held
        .as_ref()
        .map_or(0, |held| held.principal.commit_count())
        .saturating_sub(height);
    let forked = report
        .peers
        .iter()
        .filter(|o| matches!(o.standing, PeerStanding::Forked));
    let mut loose: Vec<CommitWire> = Vec::new();
    for outcome in forked {
        let Some(peer) = peers.iter().find(|p| p.peer.url == outcome.peer) else {
            continue;
        };
        // A peer that cannot serve its chain now, or whose principal does
        // not sign it, adds nothing: its fork finding stands on the rival
        // alone.
        let Ok(session) = Session::open(peer, pins, record.clock).await else {
            continue;
        };
        let Ok(patch) = signed_patch(peer.connector, &session, &record.id, None).await else {
            continue;
        };
        let mut later = Vec::new();
        for entry in patch.entries.iter().skip(height + 1).take(own_past_fork) {
            let Ok(bundle) = entry.bundle.clone() else {
                break;
            };
            later.push(bundle);
        }
        // The peer's commits past its rival follow that rival, so a holder
        // that offers a refused root with the next bundle offers the
        // commit that extends it.
        let rival_id = |b: &CommitWire| -> Option<String> {
            let alg = report
                .forks
                .first()?
                .commits
                .first()?
                .parse::<cyphr::state::TaggedDigest>()
                .ok()?
                .alg();
            Some(b.decoded().commit_id(alg)?.to_string())
        };
        let theirs = patch
            .entries
            .get(height)
            .and_then(|e| e.bundle.as_ref().ok())
            .and_then(rival_id);
        let home = theirs.and_then(|id| {
            groups
                .iter_mut()
                .find(|g| g.first().and_then(rival_id).as_deref() == Some(id.as_str()))
        });
        match home {
            Some(group) => group.extend(later),
            None => loose.extend(later),
        }
    }
    let mut bundles: Vec<CommitWire> = groups.into_iter().flatten().collect();
    bundles.extend(loose);
    bundles
}

/// The rivals of a pull and the commits that extend them, one group per
/// rival, each rival directly followed by its extensions (a rival's commits are
/// [`PullReport::branches`], linked by `pre` and `pr`). A holder whose
/// caps refuse a rival root alone offers it again with the next bundle, so
/// the next bundle must be the root's own extension: with two rivals a
/// hand-off of every root and then every extension would pair a root with
/// the wrong commit. Extensions that follow no rival come last.
pub(super) fn rivals_with_their_extensions(report: &PullReport) -> Vec<Vec<CommitWire>> {
    let id_of = |bundle: &CommitWire, like: &str| -> Option<String> {
        let alg = like.parse::<cyphr::state::TaggedDigest>().ok()?.alg();
        Some(bundle.decoded().commit_id(alg)?.to_string())
    };
    let held_of = |bundle: &CommitWire| -> Option<&HeldCommit> {
        report.branches.iter().find(|h| {
            id_of(bundle, &h.id().to_string()).as_deref() == Some(h.id().to_string().as_str())
        })
    };
    let mut pending: Vec<&CommitWire> = report.extensions.iter().collect();
    // Place `bundle`, then each pending extension of it, then theirs.
    fn place<'a>(
        bundle: &'a CommitWire,
        held_of: &dyn Fn(&CommitWire) -> Option<&'a HeldCommit>,
        pending: &mut Vec<&'a CommitWire>,
        out: &mut Vec<CommitWire>,
    ) {
        out.push(bundle.clone());
        let Some(parent) = held_of(bundle) else {
            return;
        };
        while let Some(at) = pending
            .iter()
            .position(|e| held_of(e).is_some_and(|h| h.extends(parent)))
        {
            let next = pending.remove(at);
            place(next, held_of, pending, out);
        }
    }
    let mut groups: Vec<Vec<CommitWire>> = Vec::new();
    for fork in &report.forks {
        let mut group = Vec::new();
        place(&fork.rival, &held_of, &mut pending, &mut group);
        groups.push(group);
    }
    if !pending.is_empty() {
        groups.push(pending.into_iter().cloned().collect());
    }
    groups
}

/// A commit of a rival line as the protocol's fork rule reads it: its
/// signers are those of the bundle's cozies, in bundle order, and its
/// pre-state holds the chain's keys up to the fork and the keys the line's
/// earlier commits in `line` introduced. `None` when a digest is no
/// labelled digest or the bundle is no commit: such a commit is nothing to
/// the fork rule.
pub(super) fn rival_commit(
    sequence: usize,
    id: String,
    pre: Option<String>,
    pr: String,
    bundle: &CommitWire,
    state: &cyphr::PrincipalState,
    line: &[HeldCommit],
) -> Option<HeldCommit> {
    let position = sequence as u64;
    let id: TaggedDigest = id.parse().ok()?;
    let parent = match pre {
        Some(pre) => Parent::After(pre.parse().ok()?),
        None => Parent::Genesis,
    };
    let pr: TaggedDigest = pr.parse().ok()?;
    // The commit is placed on its line before `via` is read, which needs the
    // keys the line below it introduced.
    let placed = HeldCommit::new(
        position,
        id.clone(),
        parent.clone(),
        pr.clone(),
        Authorship::of_bundle(bundle.decoded(), state, |_| true).ok()?,
    )
    .ok()?;
    let mut below: Vec<&HeldCommit> = Vec::new();
    let mut at = &placed;
    while let Some(parent) = cyphr::fork::parent_of(line, at) {
        below.push(parent);
        at = parent;
    }
    let fork = below.last().map_or(position, |b| b.position());
    let direct = |tmb: &coz::Thumbprint| {
        cyphr::fork::key_before(state, fork, tmb)
            || below
                .iter()
                .any(|b| b.authorship().introduced().contains(tmb))
    };
    let authorship = Authorship::of_bundle(bundle.decoded(), state, direct).ok()?;
    HeldCommit::new(position, id, parent, pr, authorship).ok()
}

/// Where the peer's log leaves the record's, by extension proofs, and the
/// one commit the peer holds there, proved a fork by its signatures.
///
/// A commit commits to the one before it, so the peer's log extends the
/// record's first `k` commits exactly when the two agree below position
/// `k`, and the first position at which they differ is found in O(log n)
/// asks, each answered by an extension proof (which crosses any algorithm
/// rotation on the way) checked against the record's own log at that size.
/// The peer's answers only steer; what is returned is verified from the
/// record's own chain and the peer's one commit, the way a served fork
/// item is, so a peer's word is never the evidence. `None` when no
/// position within both logs differs, or the peer's answers do not prove
/// one.
pub(super) async fn locate_fork<C: Connector>(
    record: &Record,
    connector: &C,
    head: &Root,
    branches: &mut Vec<HeldCommit>,
) -> Option<ForkFinding> {
    let held = record.held.as_ref()?;
    let overlap = held
        .principal
        .commit_count()
        .min(usize::try_from(head.size).unwrap_or(usize::MAX));
    // Whether the peer's log extends the record's first `k` commits. The
    // record pins every size of its own chain, so each answer is checked
    // against what the record holds; the head stays the peer's claim.
    let extends = async |k: usize| -> Option<bool> {
        if k as u64 == head.size {
            // The same size: the logs are the same exactly when the roots
            // are.
            return Some(held.principal.root_at(k as u64).as_ref() == Some(head));
        }
        let target = format!(
            "/proof?pg={}&size={}&claim=extends:{k}",
            percent_encode_query_value(&record.id.to_string()),
            head.size
        );
        let payload = payload_of(connector, &target).await.ok()?;
        let certificate = ExtensionOffer::certificate_from_payload(&payload).ok()?;
        let offer = ExtensionOffer::new(head.clone(), certificate);
        match verify_extension_at(&held.principal, k as u64, &offer) {
            Ok(()) => Some(true),
            Err(ExtensionFailure::NotAnExtension) => Some(false),
            Err(_) => None,
        }
    };
    if overlap == 0 || extends(overlap).await? {
        return None;
    }
    let (mut low, mut high) = (0, overlap);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if extends(mid).await? {
            low = mid;
        } else {
            high = mid;
        }
    }
    let height = low;

    let pre = held
        .commits_from(height)
        .first()?
        .pre()
        .map(ToString::to_string);
    let mut target = format!(
        "/patch?pg={}",
        percent_encode_query_value(&record.id.to_string())
    );
    if let Some(pre) = &pre {
        target.push_str(&format!("&from={}", percent_encode_query_value(pre)));
    }
    target.push_str(&format!("&to={height}"));
    let body = connector.exchange(&Request::get(target)).await.ok()?;
    let patch = crate::patch::verify_patch_body(&body, &record.id, None).ok()?;
    let [rival] = patch.entries.as_slice() else {
        return None;
    };
    let rival = rival.bundle.clone().ok()?;

    // The prefix below the fork and the record's own commit at it: `a`.
    let (base, context) = fork_context(record, height + 1).await.ok()?;
    let prefix = &context[..height.min(context.len())];
    let ours = context.get(height).and_then(|e| e.bundle.clone().ok())?;
    let proved = |rival: &CommitWire| {
        let pre = pre.as_deref().map(str::parse).transpose().ok()?;
        EvidenceItem::fork(
            record.id.clone(),
            height as u64,
            pre,
            ours.clone(),
            rival.clone(),
        )
    };
    // The prefix is replayed once, by the first attempt; a second reuses it.
    let mut state = None;
    let proof = crate::evidence::verify_item_reusing(
        &proved(&rival)?,
        &record.id,
        &base,
        prefix,
        &mut state,
    )
    .await
    .ok()
    .map(|proof| (proof, rival))?;
    // The item named the record's commit `a` and the peer's `b`.
    let [_, id] = proof.0.commits.clone();
    let [_, pr] = proof.0.prs.clone();
    let rival = rival_commit(
        height,
        id,
        proof.0.pre.clone(),
        pr,
        &proof.1,
        record.principal()?.state(),
        branches,
    )?;
    branches.push(rival);
    Some(ForkFinding {
        height,
        pre: proof.0.pre,
        commits: proof.0.commits,
        rival: proof.1,
    })
}

/// What a fork is verified against: a principal at the record's genesis
/// and the record's first `count` commits (its whole chain if it holds
/// fewer).
pub(super) async fn fork_context(
    record: &Record,
    count: usize,
) -> Result<(Principal<MemoryStorage>, Vec<PatchEntry>), &'static str> {
    let prefix = record.chain_entries(count).await?;
    let root = match &record.anchor {
        Anchor::GenesisKey(key) => Ok(key.clone()),
        Anchor::GenesisCommit(_) | Anchor::HeldPr(_) => opener_key(&prefix),
    };
    const NOT_OPENED: &str = "the record's genesis does not open a principal";
    let root = root.map_err(|_| NOT_OPENED)?;
    let mut base = Principal::implicit(root).await.map_err(|_| NOT_OPENED)?;
    base.set_clock(record.clock);
    Ok((base, prefix))
}

/// A peer that retains more than one branch serves the proof: fork
/// evidence the verifier replays from its own chain.
pub(super) async fn evidence<C: Connector>(
    record: &Record,
    connector: &C,
    outcome: &mut PeerOutcome,
    forks: &mut Vec<ForkFinding>,
    sink: &mut Sink<'_>,
) {
    let Some(held) = &record.held else { return };
    let target = format!(
        "/evidence?pg={}",
        percent_encode_query_value(&record.id.to_string())
    );
    let Ok(payload) = payload_of(connector, &target).await else {
        outcome.rejected_evidence.push(EvidenceFailure::Malformed(
            "the evidence could not be fetched".into(),
        ));
        return;
    };
    let Some(items) = payload.get("items").and_then(Value::as_array) else {
        outcome
            .rejected_evidence
            .push(EvidenceFailure::Malformed("items is not an array".into()));
        return;
    };
    // Only the record's commits up to the deepest fork an item names are
    // read: a peer that retains no rival costs the record's store nothing.
    let needed = items
        .iter()
        .filter_map(|item| item.get("height").and_then(Value::as_u64))
        .max()
        .map_or(0, |height| {
            usize::try_from(height).map_or(usize::MAX, |h| h.saturating_add(1))
        });
    let (base, prefix) = match fork_context(record, needed).await {
        Ok(context) => context,
        Err(why) => {
            outcome
                .rejected_evidence
                .push(EvidenceFailure::Malformed(why.into()));
            return;
        },
    };
    let items: Vec<&Value> = items.iter().take(MAX_EVIDENCE_ITEMS).collect();
    let chain_ids: Vec<Option<String>> = held.principal.commits().map(commit_id_of).collect();
    let set = verify_fork_items(&items, &record.id, &base, &prefix, &chain_ids).await;
    for (proof, rival) in set.forks {
        let height = usize::try_from(proof.height).unwrap_or(usize::MAX);
        if let Some((id, pr)) = proof.rival(&chain_ids)
            && let Some(commit) = rival_commit(
                height,
                id,
                proof.pre.clone(),
                pr,
                &rival,
                held.principal.state(),
                sink.branches,
            )
        {
            sink.branches.push(commit);
        }
        forks.push(ForkFinding {
            height,
            pre: proof.pre,
            commits: proof.commits,
            rival,
        });
    }
    // Lowest first, so each extension finds the line below it.
    let mut extensions = set.extensions;
    extensions.sort_by_key(|e| e.height);
    for e in extensions {
        let height = usize::try_from(e.height).unwrap_or(usize::MAX);
        if let Some(commit) = rival_commit(
            height,
            e.id,
            Some(e.pre),
            e.pr,
            &e.bundle,
            held.principal.state(),
            sink.branches,
        ) {
            sink.branches.push(commit);
        }
        sink.extensions.push(e.bundle);
    }
    outcome.rejected_evidence.extend(set.rejected);
}

/// The evidence items a pull proved, each for the kept commit (its id) it is evidence of.
/// A fork is the `principal-fork` item {kind, pg, height, pre, a: record commit, b: rival};
/// a commit extending a rival is the same item with that commit as both `a` and `b`.
pub(crate) fn fork_items(
    record: &Record,
    report: &PullReport,
    later: &[CommitWire],
) -> Vec<(String, Vec<u8>)> {
    let id_of = |bundle: &CommitWire, like: &str| -> Option<String> {
        let alg = like.parse::<cyphr::state::TaggedDigest>().ok()?.alg();
        Some(bundle.decoded().commit_id(alg)?.to_string())
    };
    let held_of = |bundle: &CommitWire| -> Option<&HeldCommit> {
        report.branches.iter().find(|h| {
            id_of(bundle, &h.id().to_string()).as_deref() == Some(h.id().to_string().as_str())
        })
    };
    let item = |height: usize, pre: &Option<String>, a: &CommitWire, b: &CommitWire| {
        let pre = pre.as_deref().map(str::parse).transpose().ok()?;
        let item = EvidenceItem::fork(record.id.clone(), height as u64, pre, a.clone(), b.clone())?;
        serde_json::to_vec(&item).ok()
    };
    let mut items = Vec::new();
    for fork in &report.forks {
        // Our commit at the height is the record's own, never an entry a
        // peer numbered so.
        let ours = record
            .held
            .as_ref()
            .and_then(|h| h.principal.commit_at(fork.height))
            .and_then(|c| CommitWire::of_commit(c).ok());
        let (Some(ours), Some(held)) = (ours.as_ref(), held_of(&fork.rival)) else {
            continue;
        };
        if let Some(bytes) = item(fork.height, &fork.pre, ours, &fork.rival) {
            items.push((held.id().to_string(), bytes));
        }
    }
    // `later` is the commits a forked peer's chain holds past its rival
    // ([`branch_bundles`]): the pull kept their place in a branch but not
    // their bytes.
    for bundle in report.extensions.iter().chain(later) {
        let Some(held) = held_of(bundle) else {
            continue;
        };
        let id = held.id().to_string();
        if items.iter().any(|(held_id, _)| *held_id == id) {
            continue;
        }
        let height = usize::try_from(held.position()).unwrap_or(usize::MAX);
        let pre = held.pre().map(ToString::to_string);
        if let Some(bytes) = item(height, &pre, bundle, bundle) {
            items.push((id, bytes));
        }
    }
    items
}

#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) branches: Vec<HeldCommit>,
    pub(crate) lines: Vec<BranchLine>,
    /// Items that did not verify against the chain: fail closed on any.
    pub(crate) refused: usize,
}

/// Re-verify `stored` items against `record`'s chain exactly as `evidence()` verifies served
/// items (fork_context + verify_fork_items + rival_commit); extensions attach to the line whose
/// last commit is their `parent` (a second extension of one commit starts its own line).
pub(crate) async fn reload(record: &Record, stored: &[Vec<u8>]) -> Kept {
    let mut kept = Kept::default();
    let mut items: Vec<Value> = Vec::new();
    for bytes in stored {
        match serde_json::from_slice(bytes) {
            Ok(i) => items.push(i),
            Err(_) => kept.refused += 1,
        }
    }
    if items.is_empty() {
        return kept;
    }
    let Some(held) = &record.held else {
        kept.refused += items.len();
        return kept;
    };
    let needed = items
        .iter()
        .filter_map(|i| i.get("height").and_then(Value::as_u64))
        .max()
        .map_or(0, |h| {
            usize::try_from(h).map_or(usize::MAX, |h| h.saturating_add(1))
        });
    let Ok((base, prefix)) = fork_context(record, needed).await else {
        kept.refused += items.len();
        return kept;
    };
    let chain_ids: Vec<Option<String>> = held.principal.commits().map(commit_id_of).collect();
    let refs: Vec<&Value> = items.iter().collect();
    let set = verify_fork_items(&refs, &record.id, &base, &prefix, &chain_ids).await;
    kept.refused += set.rejected.len();
    let mut ids: Vec<Vec<String>> = Vec::new();
    for (proof, rival) in set.forks {
        let height = usize::try_from(proof.height).unwrap_or(usize::MAX);
        let Some((id, pr)) = proof.rival(&chain_ids) else {
            kept.refused += 1;
            continue;
        };
        let Some(commit) = rival_commit(
            height,
            id.clone(),
            proof.pre.clone(),
            pr,
            &rival,
            held.principal.state(),
            &kept.branches,
        ) else {
            kept.refused += 1;
            continue;
        };
        kept.branches.push(commit);
        kept.lines.push(BranchLine {
            height,
            bundles: vec![rival],
        });
        ids.push(vec![id]);
    }
    for e in set.extensions {
        let height = usize::try_from(e.height).unwrap_or(usize::MAX);
        let Some(commit) = rival_commit(
            height,
            e.id.clone(),
            Some(e.pre.clone()),
            e.pr,
            &e.bundle,
            held.principal.state(),
            &kept.branches,
        ) else {
            kept.refused += 1;
            continue;
        };
        kept.branches.push(commit);
        let Some(at) = ids.iter().position(|l| l.contains(&e.parent)) else {
            kept.refused += 1;
            continue;
        };
        // `ids` and `kept.lines` get one entry together wherever either is
        // pushed, so `at`, a position in `ids`, indexes both; `upto` is a
        // position in `ids[at]`, which mirrors `kept.lines[at].bundles` one for
        // one, so the indexing and the truncation below stay in range.
        let Some(upto) = ids[at].iter().position(|id| *id == e.parent) else {
            continue;
        };
        if upto + 1 == ids[at].len() {
            ids[at].push(e.id);
            kept.lines[at].bundles.push(e.bundle);
        } else {
            let mut line = kept.lines[at].clone();
            line.bundles.truncate(upto + 1);
            line.bundles.push(e.bundle);
            let mut next = ids[at][..=upto].to_vec();
            next.push(e.id);
            kept.lines.push(line);
            ids.push(next);
        }
    }
    kept
}

#[cfg(test)]
mod tests;
