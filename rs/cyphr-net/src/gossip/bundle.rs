//! Importing an exchange file: a chain with no peer to pin, so no claim to attest.

use cyphr::NoTips;
use cyphr::replay::CommitWire;
use cyphr::revoke::Cutoff;

use super::pull::*;
use super::record::*;
use super::revokes::*;
use super::verdict::*;
use super::{PinError, VerifierStore};
use crate::exchange::ExchangeBundle;
use crate::patch::{ActionBundle, EntryDefect, PatchEntry};

/// Take in what an exchange file carries about the principal: each of its
/// chains compared with the record as a peer's whole chain is, and its
/// revokes verified as a peer's are. The file makes no statement of its
/// own, so there is nothing to attest and nothing is believed but what
/// replays from the anchor and verifies by signature.
pub async fn import_bundle(
    record: &mut Record,
    bundle: &ExchangeBundle,
    store: &impl VerifierStore,
) -> Result<PullReport, PinError> {
    let mut report = PullReport::default();
    for chain in &bundle.chains {
        let entries: Vec<PatchEntry> = chain
            .commits
            .iter()
            .enumerate()
            .map(|(sequence, b)| PatchEntry {
                sequence: sequence as u64,
                bundle: CommitWire::try_from(b.clone()).map_err(|_| EntryDefect::BadBlobEncoding),
            })
            .collect();
        let actions: Vec<ActionBundle> = chain
            .actions
            .iter()
            .map(|a| ActionBundle { blobs: a.decoded() })
            .collect();
        let mut outcome = PeerOutcome {
            peer: BUNDLE_PEER.to_owned(),
            standing: PeerStanding::Current,
            head: None,
            rejected_evidence: Vec::new(),
            rejected_revokes: Vec::new(),
            revoke_fetch: None,
        };
        match compare_chain(
            record,
            &entries,
            &actions,
            &mut report.branches,
            &mut NoTips,
        )
        .await
        {
            Ok((standing, forks)) => {
                outcome.standing = standing;
                for fork in forks {
                    if !report.forks.iter().any(|f| f.same_fork(&fork)) {
                        report.forks.push(fork);
                    }
                }
            },
            Err(failure) => outcome.standing = PeerStanding::Failed(failure),
        }
        report.peers.push(outcome);
    }
    let asked = record.unrevoked_keys();
    if record.held.is_some() {
        let (mut found, mut rejected) = (Vec::new(), Vec::new());
        for batch in asked.chunks(REVOKE_BATCH) {
            verify_served(
                &bundle.revoked,
                batch,
                BUNDLE_PEER,
                &mut found,
                &mut rejected,
            );
        }
        for revoke in found {
            // The key is dead in the record's memory before the store is
            // written, so a store that fails leaves the verdict closed.
            let cutoff = Cutoff((record.clock)());
            let first = matches!(
                record.dead.entry(revoke.tmb.to_b64()),
                std::collections::btree_map::Entry::Vacant(_)
            );
            if first {
                record.dead.insert(revoke.tmb.to_b64(), cutoff.0);
            }
            let noted = note_revoke(store, &revoke, cutoff).await;
            if first {
                report.revoked.push(revoke);
            }
            noted?;
        }
        if let Some(outcome) = report.peers.first_mut() {
            outcome.rejected_revokes.extend(rejected);
        }
    }
    Ok(report)
}

/// The name an exchange file's outcome carries in a [`PullReport`].
pub const BUNDLE_PEER: &str = "bundle";
