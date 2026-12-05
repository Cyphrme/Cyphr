//! The offline `init` command: the one place the server's own principal is
//! created. `serve` only finds it, so a store that does not hold the
//! server's key is never silently given a second identity.
//!
//! Unlike the other offline commands, `init` creates the store when the data
//! directory holds none (a fresh server), and works on a store that already
//! holds other principals (a witness that becomes keyed).

use super::OpsError;
use crate::AppState;
use crate::auth::principal::ServerPrincipal;
use crate::config::ServerConfig;

/// Create the server principal for the key at `config.signing_key_path`;
/// refuses when a principal in the store already holds that key.
pub async fn init(config: &ServerConfig) -> Result<String, OpsError> {
    let Some(key_path) = config.signing_key_path.clone() else {
        return Err(OpsError::Refused(
            "no signing key path configured (--signing-key-path)".into(),
        ));
    };
    let state = AppState::new(config.clone()).map_err(|e| OpsError::Store {
        what: "opening the data directory (is a server still running on it?)",
        source: e,
    })?;
    let identity = state.identity().cloned().ok_or_else(|| {
        OpsError::Refused(format!(
            "{} holds no loadable signing key",
            key_path.display()
        ))
    })?;
    state
        .engine
        .rebuild_index_from_manifests()
        .await
        .map_err(OpsError::store("healing the index"))?;
    let principal = ServerPrincipal::create(&state.engine, identity, &key_path)
        .await
        .map_err(OpsError::store("creating the server principal"))?;
    Ok(format!("created server principal {}", principal.pg()))
}
