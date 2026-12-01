//! Identity inspection command.

use cyphr::{PrincipalGenesis, StateDigest};

use super::common::{CliPrincipal, labelled_thumbprint, load_principal_from_engine, parse_store};
use crate::{Cli, OutputFormat};

/// Run the inspect command.
pub fn run(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<()> {
    let store = parse_store(cli)?;
    let keystore = super::common::open_backend(cli)?;
    let principal = load_principal_from_engine(&store, &keystore, identity)?;

    match cli.format {
        OutputFormat::Json => {
            let active_keys: Vec<_> = principal
                .active_keys()
                .map(|k| {
                    Ok(serde_json::json!({
                        "tmb": labelled_thumbprint(k.tmb())?,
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
                "ks": format_ks(&principal),
                "as": format_as(&principal),
                "active_keys": active_keys,
                "commit_count": principal.commits().count(),
                "tip": cyphr_storage::export_commits(&principal)?
                    .into_iter()
                    .rfind(|l| !l.commit_id.is_empty())
                    .map(|l| l.commit_id),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            println!("Identity: {}", format_pg(&principal));
            println!();
            println!("State:");
            println!("  PR: {}", format_pr(&principal));
            println!("  PG: {}", format_pg(&principal));
            println!("  KS: {}", format_ks(&principal));
            println!("  AS: {}", format_as(&principal));
            println!();

            let active: Vec<_> = principal.active_keys().collect();

            println!("Active Keys ({}):", active.len());
            for key in active {
                let tag_str = key.tag().unwrap_or("-");
                println!(
                    "  {} ({}) [{}]",
                    labelled_thumbprint(key.tmb())?,
                    key.alg(),
                    tag_str
                );
            }

            println!();
            println!("Commits: {}", principal.commits().count());
        },
    }

    Ok(())
}

// ============================================================================
// Display helpers (unique to inspect)
// ============================================================================

/// Format KeyRoot for display.
fn format_ks(principal: &CliPrincipal) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};

    let ks = principal.key_root();
    let hash_alg = principal.hash_alg();

    // A Dead principal has no KR (SPEC 3.7).
    let Some(ks) = ks else {
        return "<none>".to_string();
    };
    ks.get(hash_alg)
        .map(Base64UrlUnpadded::encode_string)
        .unwrap_or_else(|| "<no variant>".to_string())
}

/// Format AuthRoot for display.
fn format_as(principal: &CliPrincipal) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};

    let auth_root = principal.auth_root();
    let hash_alg = principal.hash_alg();

    // A Dead principal has no AR (SPEC 3.7).
    let Some(auth_root) = auth_root else {
        return "<none>".to_string();
    };
    auth_root
        .get(hash_alg)
        .map(Base64UrlUnpadded::encode_string)
        .unwrap_or_else(|| "<no variant>".to_string())
}

/// Format PrincipalRoot for display.
fn format_pr(principal: &CliPrincipal) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};

    let pr = principal.pr();
    let hash_alg = principal.hash_alg();

    pr.get(hash_alg)
        .map(Base64UrlUnpadded::encode_string)
        .unwrap_or_else(|| "<no variant>".to_string())
}

/// Format PrincipalGenesis for display.
fn format_pg(principal: &CliPrincipal) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};

    let hash_alg = principal.hash_alg();

    principal
        .pg()
        .and_then(|pg| pg.get(hash_alg))
        .map(Base64UrlUnpadded::encode_string)
        .unwrap_or_else(|| "<none>".to_string())
}
