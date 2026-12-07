//! `verify-all`: every stored chain, replayed.

use std::fmt;

use cyphr::PrincipalGenesis;
use cyphr_storage::engine::QuarantineReason;

use super::{OpsError, PrincipalWalk, open};
use crate::config::ServerConfig;

/// A chain (or manifest) the replay could not reproduce.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    /// The principal it belongs to, when known.
    pub principal: Option<PrincipalGenesis>,
    pub why: String,
}

/// The outcome of [`verify_all`].
#[derive(Debug)]
pub struct VerifyReport {
    pub principals: usize,
    pub failures: Vec<Failure>,
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for x in &self.failures {
            writeln!(
                f,
                "FAIL {}: {}",
                x.principal
                    .as_ref()
                    .map_or_else(|| "(unknown principal)".to_owned(), ToString::to_string),
                x.why
            )?;
        }
        write!(
            f,
            "{} principal(s) replayed, {} failure(s)",
            self.principals,
            self.failures.len()
        )
    }
}

/// Replay every stored chain from the blob store: the index is rebuilt
/// from scratch through the admission path (every manifest's blobs
/// re-verified from genesis), then each principal is replayed onto its
/// commit log. A manifest kept out as fork evidence is retained evidence,
/// not damage, and is not a failure.
pub async fn verify_all(config: &ServerConfig) -> Result<VerifyReport, OpsError> {
    let state = open(config)?;
    let rebuild = state
        .engine
        .rebuild_index_from_scratch_with_report()
        .await
        .map_err(OpsError::store("replaying the blob store"))?;
    let mut failures: Vec<Failure> = rebuild
        .quarantined
        .into_iter()
        .filter(|q| !matches!(q.reason, QuarantineReason::Fork(_)))
        .map(|q| Failure {
            principal: q.principal_id,
            why: format!("manifest {:?} left out: {:?}", q.manifest, q.reason),
        })
        .collect();
    let mut principals = 0usize;
    let mut walk = PrincipalWalk::start(&state).await?;
    while let Some((id, _)) = walk.next().await? {
        let id = &id;
        principals += 1;
        // The replay itself is what is being checked, so this asks for it
        // outright, where every other reader takes the kept state.
        let replayed = async {
            let genesis = state.engine.resolve_genesis(id, &[]).await?;
            state.engine.load_principal(id, genesis).await.map(drop)
        }
        .await;
        if let Err(e) = replayed {
            failures.push(Failure {
                principal: Some(id.clone()),
                why: e.to_string(),
            });
        }
    }
    Ok(VerifyReport {
        principals,
        failures,
    })
}
