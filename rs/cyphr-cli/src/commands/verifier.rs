//! The verifier: `verify`, `watch`, `audit` and `gossip export|import`.
//!
//! All of them are one round of the pull step ([`cyphr_net::pull`])
//! over a peer set (HTTP peers, or a bundle file served as peers), against
//! a record rebuilt from the local store. What the pull returns is what is
//! persisted (new commits, rival branches and naked revokes into the store;
//! peers and forks into the [`state`](crate::state) file) and printed. No
//! verdict rule lives here: classification is the pull step's, and whether
//! a fork stands, which heads are live and who settled a fork are the
//! store's [`assess`](cyphr_storage::engine::StorageEngine::assess), the
//! rule a peer applies, over the branches this verifier holds as a peer
//! holds them.
//!
//! What a verdict claims is bounded by what was seen: Active means no fork
//! was seen among the peers that answered this round, not that no fork
//! exists. A peer that lists a single branch head is not asked for
//! evidence, and a peer's evidence is read only up to a fixed number of
//! items, so a peer that pads its list with items that do not verify can
//! push a real fork past what is read.

use std::sync::Arc;
use std::time::Duration;

use cyphr::PrincipalGenesis;
use cyphr::principal::system_clock;
use cyphr::replay::WireBundle;
use cyphr_net::gossip::{PinError, VerifierStore};
use cyphr_net::{
    BundleError, ExchangeBundle, HttpConnector, HttpOptions, PeerAddr, PinnedPeer, peer_patch, pin,
};
use cyphr_storage::verifier::EngineStore;
use serde_json::{Value, json};

use super::common::{block_on, current_timestamp, parse_or_create_store, parse_store, store_path};
use crate::choices::Choices;
use crate::state::{RecoveryChoice, VerifierState, path_for};
use crate::{Cli, Error, Exit, OutputFormat};

mod round;
use round::{EmbedLimits, Prefailed, Round, Store, fork_views, held_of, import_round, pull_round};

/// Seconds a view may age before `verify` reports it as stale, absent a
/// choice.
const DEFAULT_FRESHNESS_SECS: u64 = 300;

/// What a run was told: the flags, with the choices file behind them.
pub struct Inputs<'a> {
    /// The identity (the principal's genesis, base64url).
    pub identity: &'a PrincipalGenesis,
    /// `--peer` flags.
    pub peers: &'a [String],
    /// `--anchor`.
    pub anchor: Option<&'a str>,
    /// `--choices`.
    pub choices: Option<&'a std::path::Path>,
    /// `--freshness-secs`.
    pub freshness: Option<u64>,
    /// `--max-embed-visits` and `--max-embed-located`.
    pub embed: crate::EmbedFlags,
}

fn emit(cli: &Cli, value: &Value, table: impl FnOnce()) -> crate::Result<()> {
    match cli.format {
        OutputFormat::Json => outln!("{}", serde_json::to_string_pretty(value)?),
        OutputFormat::Table => table(),
    }
    Ok(())
}

fn print_table(v: &Value) {
    outln!("Standing: {}", v["verdict"].as_str().unwrap_or(""));
    outln!("  tip: {}", v["tip"].as_str().unwrap_or(""));
    outln!(
        "  anchor: {} ({})",
        v["anchor"]["value"].as_str().unwrap_or(""),
        v["anchor"]["source"].as_str().unwrap_or("")
    );
    for p in v["peers"].as_array().into_iter().flatten() {
        outln!(
            "  peer {}: {} (answered {})",
            p["peer"].as_str().unwrap_or(""),
            p["standing"].as_str().unwrap_or(""),
            p["answered_at"]
        );
    }
    outln!(
        "  freshness: newest pull {}s ago; principal's newest now {}s ago (verifier clock)",
        v["freshness"]["pull_age_secs"],
        v["freshness"]["principal_now_age_secs"]
    );
    outln!("  branches: {}", v["branches"]);
    if let Some(by) = v["resolved_by"].as_str() {
        outln!("  resolved by key: {by}");
    }
    if let Some(note) = v["recovery"]["note"].as_str() {
        outln!("  {note}");
    }
    if let Some(e) = v.get("evidence") {
        outln!("  evidence: {e}");
    }
}

/// The peers and freshness a run uses: flags win over the choices file.
fn settings(inputs: &Inputs<'_>) -> crate::Result<(Vec<String>, Option<String>, u64)> {
    let choices = inputs
        .choices
        .map(Choices::load)
        .transpose()?
        .unwrap_or_default();
    let peers = if inputs.peers.is_empty() {
        choices.peers
    } else {
        inputs.peers.to_vec()
    };
    let freshness = inputs
        .freshness
        .or(choices.freshness_secs)
        .unwrap_or(DEFAULT_FRESHNESS_SECS);
    Ok((
        peers,
        inputs.anchor.map(str::to_owned).or(choices.anchor),
        freshness,
    ))
}

/// Print the relying party's single-peer warning, once per run however many
/// rounds `watch` makes.
fn warn_if_single_peer(urls: &[String]) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    if let Some(warning) = cyphr_net::Trust::single_peer_warning(urls) {
        WARNED.call_once(|| eprintln!("warning: {warning}"));
    }
}

/// One verify round over HTTP peers: the value `verify`, `watch` and
/// `audit` print.
fn verify_once(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Value> {
    let (urls, anchor, freshness) = settings(inputs)?;
    if urls.is_empty() {
        return Err(Error::NoPeers);
    }
    warn_if_single_peer(&urls);
    let mut options = HttpOptions::new(Duration::from_secs(cli.peer_timeout_secs));
    options.allow_cleartext = cli.allow_cleartext;
    let embed = EmbedLimits::of(&inputs.embed);
    let store = Arc::new(parse_or_create_store(cli)?.with_embed_budget(embed.visits));
    let verifier = EngineStore::new(Arc::clone(&store));
    // Each URL is pinned first, as the principal it answers `/server` as:
    // a peer that cannot be pinned (keyless, unreachable, an identity that
    // changed, a chain that went back) is a failed peer of this round, and
    // is told with the URL and the reason.
    let mut pinned = Vec::new();
    let mut prefailed = Vec::new();
    for url in &urls {
        let url = url.trim_end_matches('/');
        let connector = match HttpConnector::connect(url, &options) {
            Ok(connector) => connector,
            Err(e) => {
                prefailed.push(Prefailed::of(url, e.to_string(), None));
                continue;
            },
        };
        match block_on(pin(
            &PeerAddr(url.to_owned()),
            &connector,
            &verifier,
            system_clock,
        ))? {
            Ok(peer) => pinned.push((peer, connector)),
            Err(e) => {
                let version = match &e {
                    PinError::UnsupportedVersion {
                        found, supported, ..
                    } => Some((*found, *supported)),
                    _ => None,
                };
                prefailed.push(Prefailed::of(url, e.to_string(), version));
            },
        }
    }
    let peers: Vec<PinnedPeer<'_, HttpConnector>> = pinned
        .iter()
        .map(|(peer, connector)| PinnedPeer { peer, connector })
        .collect();
    let round = match Round::open(
        cli,
        Arc::clone(&store),
        inputs.identity,
        anchor.as_deref(),
        freshness,
        embed,
        None,
    ) {
        // First contact with no anchor and no history: the genesis commit a
        // peer serves is a hint, reported as one, never as trust.
        Err(Error::AnchorRule(_)) if anchor.is_none() => {
            let first = block_on(genesis_hint(inputs.identity, &peers, &verifier))?;
            Round::open(
                cli,
                Arc::clone(&store),
                inputs.identity,
                None,
                freshness,
                embed,
                first.as_ref(),
            )?
        },
        other => other?,
    };
    block_on(pull_round(&round, &peers, &prefailed))?
}

/// The first commit any of `peers` serves for `identity`, as the principal
/// each was pinned as signed it: the one place a verifier with no anchor
/// and no history can read an opener from.
async fn genesis_hint(
    identity: &PrincipalGenesis,
    peers: &[PinnedPeer<'_, HttpConnector>],
    store: &Store,
) -> Option<WireBundle> {
    for peer in peers {
        if let Ok(patch) = peer_patch(peer, identity, None, store, system_clock).await
            && let Some(Ok(first)) = patch.entries.into_iter().next().map(|e| e.bundle)
        {
            return Some(first.into_wire());
        }
    }
    None
}

/// Whether a round's printed verdict is the clean one: the principal is
/// Active, no peer failed, and no peer is behind or forked.
fn exit_of(out: &Value) -> Exit {
    let peers_ok = out["peers"]
        .as_array()
        .into_iter()
        .flatten()
        .all(|p| matches!(p["standing"].as_str(), Some("current" | "extended")));
    let none_failed = out["peers_failed"].as_array().is_some_and(Vec::is_empty);
    Exit::from_clean(out["verdict"] == "Active" && peers_ok && none_failed)
}

/// `cyphr verify`.
pub fn verify(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Exit> {
    let out = verify_once(cli, inputs)?;
    emit(cli, &out, || print_table(&out))?;
    Ok(exit_of(&out))
}

/// `cyphr watch`: `verify` every `interval_secs`, `rounds` times (forever
/// when `None`). A round that fails is reported and does not end the watch:
/// a peer that is down is what a watch is for. The exit is `verify`'s, for
/// the worst round seen: any round that was not clean, or that errored,
/// makes it unclean.
pub fn watch(
    cli: &Cli,
    inputs: &Inputs<'_>,
    interval_secs: u64,
    rounds: Option<u64>,
) -> crate::Result<Exit> {
    let mut done = 0u64;
    let mut worst = Exit::Clean;
    loop {
        let round = match verify_once(cli, inputs) {
            Ok(out) => {
                match cli.format {
                    OutputFormat::Json => outln!("{}", serde_json::to_string(&out)?),
                    OutputFormat::Table => print_table(&out),
                }
                exit_of(&out)
            },
            Err(e) => {
                match cli.format {
                    OutputFormat::Json => outln!(
                        "{}",
                        json!({"error": {"kind": e.kind(), "message": e.to_string()}})
                    ),
                    OutputFormat::Table => outln!("error: {e}"),
                }
                Exit::Unclean
            },
        };
        if round == Exit::Unclean {
            worst = Exit::Unclean;
        }
        done += 1;
        if rounds.is_some_and(|r| done >= r) {
            return Ok(worst);
        }
        std::thread::sleep(Duration::from_secs(interval_secs));
    }
}

/// `cyphr audit`: `verify`, with the evidence held printed in full.
pub fn audit(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Exit> {
    let mut out = verify_once(cli, inputs)?;
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        inputs.identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (forks, revoked) = block_on(held_of(&round))??;
    out["held"] = json!({
        "forks": forks.iter().map(|f| json!({"height": f.height, "pre": f.pre,
            "commits": f.commits, "first_seen": f.first_seen,
            "resolution": f.resolution.as_ref().map(|r| json!({"kept": r.kept, "abandoned": r.abandoned, "by": r.by}))})).collect::<Vec<_>>(),
        "revoked": revoked.iter().map(|r| json!({"tmb": r.tmb, "rvk": r.rvk})).collect::<Vec<_>>(),
    });
    emit(cli, &out, || {
        print_table(&out);
        outln!("  held: {}", out["held"]);
    })?;
    Ok(exit_of(&out))
}

/// `cyphr unpin`: forget the pin of `peer`, the one explicit way to pin it
/// anew. A peer never pinned stores nothing.
pub fn unpin(cli: &Cli, peer: &str) -> crate::Result<()> {
    // Pins are kept under the URL as `verify` trims it.
    let url = peer.trim_end_matches('/');
    let verifier = EngineStore::new(Arc::new(parse_store(cli)?));
    block_on(verifier.forget(url))??;
    let out = json!({"peer": url, "unpinned": true});
    emit(cli, &out, || outln!("Unpinned {url}"))
}

/// What `cyphr recover` was asked to do.
pub enum Recover<'a> {
    /// Drop the choice: no branch is trusted.
    Clear,
    /// Trust the branch head `head`, with the reason recorded beside it.
    Choose {
        /// The head to trust.
        head: &'a str,
        /// Why.
        reason: Option<&'a str>,
    },
}

/// `cyphr recover`: set, replace or clear the local branch-head choice for
/// a principal in Error, or one whose fork was resolved fraudulently (the
/// abandoned head is then the choice). Local only: it touches the verifier state file and
/// nothing a server or a commit sees.
pub fn recover(cli: &Cli, identity: &PrincipalGenesis, action: &Recover<'_>) -> crate::Result<()> {
    let path = path_for(store_path(cli)?);
    let mut state = VerifierState::load(&path)?;
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (forks, _) = block_on(held_of(&round))??;
    let entry = state.principals.entry(identity.clone()).or_default();
    entry.recovery = match *action {
        Recover::Clear => None,
        Recover::Choose { head, reason } => {
            if !fork_views(&forks)
                .iter()
                .any(|f| f.alternatives().contains(&head))
            {
                return Err(Error::InvalidArgument(format!(
                    "{head} is not a head of a fork held for {identity} that the protocol leaves \
                     open to choice (either head of an unresolved fork, the abandoned head of a \
                     resolved one): run `verify` first"
                )));
            }
            Some(RecoveryChoice {
                head: head.to_owned(),
                reason: reason.map(str::to_owned),
                chosen_at: current_timestamp(),
            })
        },
    };
    let out = json!({"identity": identity, "recovery": entry.recovery});
    state.save(&path)?;
    emit(cli, &out, || match &out["recovery"] {
        Value::Null => outln!("recovery choice cleared: no branch chosen"),
        c => outln!("recovery choice: trusting {}", c["head"]),
    })
}

/// `cyphr gossip export`: the record, the other branch of each fork held,
/// and the naked revokes held, as one file.
pub fn export(cli: &Cli, identity: &PrincipalGenesis, file: &std::path::Path) -> crate::Result<()> {
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (held_forks, held_revoked) = block_on(held_of(&round))??;
    let record = block_on(round.record())??;
    if record.tip().is_none() {
        return Err(Error::EmptyHistory(identity.to_string()));
    }
    let forks: Vec<cyphr_net::ForkFinding> = held_forks
        .iter()
        .filter(|f| f.resolution.is_none())
        .map(|f| cyphr_net::ForkFinding {
            height: f.height,
            pre: f.pre.clone(),
            commits: f.commits.clone(),
            rival: f.rival.clone(),
        })
        .collect();
    let revoked = held_revoked.iter().map(|r| r.envelope.clone()).collect();
    let bundle = ExchangeBundle::export(&record, &forks, revoked);
    std::fs::write(file, serde_json::to_vec_pretty(&bundle)?)?;
    let out = json!({"identity": identity, "file": file.display().to_string(),
        "chains": bundle.chains.len(), "revoked": bundle.revoked.len()});
    emit(cli, &out, || {
        outln!(
            "Exported {} chain(s) to {}",
            bundle.chains.len(),
            file.display()
        );
    })
}

/// `cyphr gossip import`: replay a bundle file through the pull step, as
/// if each chain in it were a peer.
pub fn import(
    cli: &Cli,
    identity: &PrincipalGenesis,
    file: &std::path::Path,
    anchor: Option<&str>,
) -> crate::Result<()> {
    let bundle = ExchangeBundle::parse(&std::fs::read(file)?).map_err(|e| match e {
        BundleError::UnsupportedVersion { found, supported } => {
            Error::BundleVersion { found, supported }
        },
        BundleError::Malformed(why) => Error::InvalidArgument(format!("bundle file: {why}")),
    })?;
    let first = bundle.chains.first().and_then(|c| c.commits.first());
    let store = Arc::new(parse_or_create_store(cli)?);
    let round = Round::open(
        cli,
        store,
        identity,
        anchor,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        first,
    )?;
    if bundle.principal_id != *round.identity {
        return Err(Error::InvalidArgument(format!(
            "the bundle is of {}, not {identity}",
            bundle.principal_id
        )));
    }
    let out = block_on(import_round(&round, &bundle))??;
    emit(cli, &out, || print_table(&out))
}

#[cfg(test)]
mod tests {
    use cyphr_storage::blob::BlobStoreError;
    use cyphr_storage::engine::EngineError;

    /// A failed sync is a fault of the store, so the round reports an
    /// error and not a kept commit; a refusal is the store's verdict. The
    /// CLI store is a concrete fjall store whose sync cannot be made to
    /// fail from here, so the classification is what is pinned. Turns red
    /// if `DurabilityLost` is read as a refusal.
    #[test]
    fn a_failed_sync_is_a_fault_and_a_refusal_is_not() {
        assert!(EngineError::DurabilityLost("eio".into()).is_store_fault());
        assert!(EngineError::BlobStore(BlobStoreError::Backend("x".into())).is_store_fault());
        assert!(!EngineError::BranchLimit { key: "k".into() }.is_store_fault());
        assert!(!EngineError::Protocol(cyphr::Error::CommitMismatch).is_store_fault());
    }
}
