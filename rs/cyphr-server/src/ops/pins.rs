//! The offline `unpin` command: the one explicit way to forget a gossip
//! peer's pin.

use super::{OpsError, open};
use crate::config::ServerConfig;

/// Forget the pin of the peer at `url` in the stopped server's store, so its
/// next gossip round pins whatever answers there as it now is. A URL never
/// pinned changes nothing.
pub async fn unpin(config: &ServerConfig, url: &str) -> Result<String, OpsError> {
    let state = open(config)?;
    state
        .engine
        .forget_pin(url)
        .await
        .map_err(OpsError::store("forgetting a pin"))?;
    Ok(format!("unpinned {url}"))
}
