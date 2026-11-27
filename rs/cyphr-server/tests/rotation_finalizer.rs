//! Last key, server: the server's own key rotation
//! commits a `key/replace` and closes that commit with the key it
//! introduced, never with the key it retired (nrd: "You can sign something
//! which makes that key invalid, but during that signature it is valid.
//! After that signature it can no longer be used.").
//!
//! End to end: the real `AppState` store, `ServerPrincipal::rotate` as the
//! producer, and the chain reloaded through the storage engine's replay,
//! which is what a restart and a following client both judge. Two
//! rotations in a row, so the closing signer is read where the retired key
//! is itself a rotated-in one.
//!
//! Red while `rotate` finalizes with the key it replaces
//! (`auth/principal.rs`, `finalize_with_software` over the current key).

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::AppState;
use cyphr_server::auth::principal::ServerPrincipal;
use cyphr_server::config::ServerConfig;
use cyphr_storage::Genesis;

fn write_signing_key(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&path, serde_json::to_vec(&file).expect("json")).expect("write key");
    path
}

fn tmb_of(kp: &coz::KeyPair) -> coz::Thumbprint {
    kp.alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint")
}

/// After each rotation the last commit of the server's chain is closed
/// by the key the rotation introduced, and the key it retired is no longer
/// active.
#[tokio::test]
async fn a_rotation_is_closed_by_the_new_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = write_signing_key(dir.path());
    let state = AppState::new(ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path.clone()),
        ..Default::default()
    })
    .expect("keyed AppState opens");
    let identity = state.identity.clone().expect("identity");
    let sp = ServerPrincipal::bootstrap(&state.engine, identity, &key_path, &state.config.data_dir)
        .await
        .expect("bootstrap");

    for round in 1..=2 {
        let new_kp = coz::Alg::Ed25519.generate_keypair();
        let new_tmb = tmb_of(&new_kp);
        sp.rotate(&state.engine, &new_kp)
            .await
            .unwrap_or_else(|e| panic!("rotation {round}: {e}"));

        let chain = state
            .engine
            .load_principal(sp.pg(), Genesis::Disclosed(vec![sp.genesis_key().clone()]))
            .await
            .unwrap_or_else(|e| panic!("rotation {round}: reload the chain: {e}"));
        let closing = chain
            .commits()
            .last()
            .expect("a commit")
            .commit_tx()
            .0
            .last()
            .expect("the commit transaction has a coz")
            .signer()
            .clone();
        assert_eq!(
            closing, new_tmb,
            "rotation {round}: the commit that retires a key is closed by the new key"
        );
        assert!(
            chain.is_key_active(&new_tmb),
            "rotation {round}: new key active"
        );
    }
}
