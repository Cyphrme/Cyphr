//! Identity inspection command.

use cyphr::{PrincipalGenesis, StateDigest};

use super::common::{
    CliPrincipal, labelled_key, load_principal_from_engine, load_principal_from_keystore,
    parse_store, refuse_interrupted_swap, store_exists, store_path,
};
use crate::{Cli, OutputFormat};

/// Run the inspect command.
pub fn run(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    // A read opens no store that is not there: an identity not yet
    // committed is read from the keystore alone, after the interrupted-swap
    // check that every absent store owes.
    let principal = if store_exists(cli)? {
        load_principal_from_engine(&parse_store(cli)?, &keystore, identity)?
    } else {
        let path = store_path(cli)?;
        refuse_interrupted_swap(path)?;
        eprintln!(
            "no store at {}; showing the keystore's uncommitted view",
            path.display()
        );
        load_principal_from_keystore(&keystore, identity)?
    };

    match cli.format {
        OutputFormat::Json => {
            let active_keys: Vec<_> = principal
                .active_keys()
                .map(|k| {
                    Ok(serde_json::json!({
                        "tmb": labelled_key(k)?,
                        "alg": k.alg(),
                        "tag": k.tag(),
                        "first_seen": k.first_seen(),
                        "last_used": k.last_used(),
                    }))
                })
                .collect::<crate::Result<_>>()?;

            let output = serde_json::json!({
                "pr": format_pr(&principal),
                "pg": format_pg(&principal),
                "kr": format_kr(&principal),
                "ar": format_ar(&principal),
                "active_keys": active_keys,
                "commit_count": principal.commits().count(),
                "tip": cyphr_storage::export_commits(&principal)?
                    .into_iter()
                    .rfind(|l| !l.commit_id.is_empty())
                    .map(|l| l.commit_id),
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Identity: {}", format_pg(&principal));
            outln!();
            outln!("State:");
            outln!("  PR: {}", format_pr(&principal));
            outln!("  PG: {}", format_pg(&principal));
            outln!("  KR: {}", format_kr(&principal));
            outln!("  AR: {}", format_ar(&principal));
            outln!();

            let active: Vec<_> = principal.active_keys().collect();

            outln!("Active Keys ({}):", active.len());
            for key in active {
                let tag_str = key.tag().unwrap_or("-");
                outln!("  {} ({}) [{}]", labelled_key(key)?, key.alg(), tag_str);
            }

            outln!();
            outln!("Commits: {}", principal.commits().count());
        },
    }

    Ok(())
}

// ============================================================================
// Display helpers (unique to inspect)
// ============================================================================

/// A root's bytes as the labelled digest every hash is printed as
/// (`ALG:digest`): a bare one names no algorithm.
fn labelled(alg: cyphr::HashAlg, bytes: &[u8]) -> String {
    cyphr::state::TaggedDigest::new(alg, bytes.to_vec())
        .map_or_else(|_| "<malformed digest>".to_string(), |d| d.to_string())
}

/// Format KeyRoot for display.
fn format_kr(principal: &CliPrincipal) -> String {
    let alg = principal.hash_alg();
    // A Dead principal has no KR (SPEC 3.7).
    let Some(ks) = principal.key_root() else {
        return "<none>".to_string();
    };
    ks.get(alg)
        .map_or_else(|| "<no variant>".to_string(), |b| labelled(alg, b))
}

/// Format AuthRoot for display.
fn format_ar(principal: &CliPrincipal) -> String {
    let alg = principal.hash_alg();
    // A Dead principal has no AR (SPEC 3.7).
    let Some(auth_root) = principal.auth_root() else {
        return "<none>".to_string();
    };
    auth_root
        .get(alg)
        .map_or_else(|| "<no variant>".to_string(), |b| labelled(alg, b))
}

/// Format PrincipalRoot for display.
fn format_pr(principal: &CliPrincipal) -> String {
    let alg = principal.hash_alg();
    principal
        .pr()
        .get(alg)
        .map_or_else(|| "<no variant>".to_string(), |b| labelled(alg, b))
}

/// Format PrincipalGenesis for display.
fn format_pg(principal: &CliPrincipal) -> String {
    let alg = principal.hash_alg();
    principal
        .pg()
        .and_then(|pg| pg.get(alg).map(|b| labelled(alg, b)))
        .unwrap_or_else(|| "<none>".to_string())
}
