//! ParsedCoz commands.

use cyphr::{PrincipalGenesis, StateDigest};

use super::common::{
    CliPrincipal, get_commits_from_engine, labelled_signer, load_key_from_keystore,
    load_principal_from_engine, parse_store,
};
use crate::{Cli, Error, OutputFormat, TxCommands};

/// Run a tx subcommand.
pub fn run(cli: &Cli, command: &TxCommands) -> crate::Result<()> {
    match command {
        TxCommands::List { identity } => list(cli, identity),
        TxCommands::Verify { identity } => verify(cli, identity),
    }
}

/// List cozies for an identity.
fn list(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<()> {
    let principal = load_identity(cli, identity)?;

    let cozies: Vec<_> = principal.iter_all_cozies().collect();

    match cli.format {
        OutputFormat::Json => {
            let tx_list: Vec<_> = cozies
                .iter()
                .enumerate()
                .map(|(i, tx)| {
                    Ok(serde_json::json!({
                        "index": i,
                        "kind": tx.kind().to_string(),
                        "signer": labelled_signer(tx)?,
                        "timestamp": tx.now(),
                        "czd": super::common::labelled_czd(tx.hash_alg(), tx.czd())?,
                    }))
                })
                .collect::<crate::Result<Vec<serde_json::Value>>>()?;

            let output = serde_json::json!({
                "identity": identity,
                "transaction_count": cozies.len(),
                "cozies": tx_list,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Transactions for: {identity}");
            outln!();

            if cozies.is_empty() {
                outln!("  (no cozies - genesis state)");
            } else {
                for (i, tx) in cozies.iter().enumerate() {
                    outln!(
                        "  [{}] {} by {} @ {}",
                        i,
                        tx.kind(),
                        labelled_signer(tx)?,
                        tx.now()
                    );
                }
            }

            outln!();
            outln!("Total: {} cozies", cozies.len());
        },
    }

    Ok(())
}

/// Verify coz chain integrity for an identity.
pub fn verify(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<()> {
    let store = parse_store(cli)?;

    // Load commits from store. A real storage error here (corrupted
    // index, missing blob, etc.) must propagate -- collapsing it into an
    // empty Vec would make this indistinguishable from a genuine
    // zero-commit genesis identity and falsely report "OK, genesis state
    // verified" over data that actually failed to load.
    let commits = get_commits_from_engine(&store, identity)?;

    if commits.is_empty() {
        // Genesis state - verify by reconstructing from keystore
        let keystore = super::common::open_backend(cli)?;
        let key = load_key_from_keystore(&keystore, &super::common::keystore_name(identity)?)?;
        let principal = cyphr::PrincipalState::genesis(key)?;

        // Verify PG matches (L1 has no PG)
        if let Some(pg) = principal.pg() {
            check_pg(pg, identity)?;
        }

        match cli.format {
            OutputFormat::Json => {
                let output = serde_json::json!({
                    "identity": identity,
                    "status": "OK",
                    "commits_verified": 0,
                    "transactions_verified": 0,
                    "message": "genesis state verified",
                });
                outln!("{}", serde_json::to_string_pretty(&output)?);
            },
            OutputFormat::Table => {
                outln!("Verification: OK");
                outln!("  Identity: {identity}");
                outln!("  Commits: 0 (genesis state)");
                outln!("  Transactions: 0");
            },
        }

        return Ok(());
    }

    // Detect implicit genesis: if identity (PR) is in keystore, it's an implicit genesis identity
    let keystore = super::common::open_backend(cli)?;
    let principal = load_principal_from_engine(&store, &keystore, identity)?;

    // Verify PG matches
    if let Some(pg) = principal.pg() {
        check_pg(pg, identity)?;
    }

    // Verify state digests from commits match computed state
    let Some(last_commit) = commits.last() else {
        return Ok(());
    };
    // The stored PR is labelled; compare on the algorithm it names.
    let stored: cyphr::state::TaggedDigest =
        last_commit.pr.parse().map_err(|e| Error::PrMismatch {
            computed: String::new(),
            stored: format!("{} (not a labelled digest: {e})", last_commit.pr),
        })?;
    let computed_bytes = principal.pr().get(stored.alg());
    if computed_bytes != Some(stored.as_bytes()) {
        let computed = computed_bytes
            .and_then(|b| cyphr::state::TaggedDigest::new(stored.alg(), b.to_vec()).ok())
            .map_or_else(|| format!("no {} variant", stored.alg()), |d| d.to_string());
        return Err(Error::PrMismatch {
            computed,
            stored: stored.to_string(),
        });
    }
    let computed_pr = stored.to_string();

    let tx_count: usize = principal.iter_all_cozies().count();

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "identity": identity,
                "status": "OK",
                "commits_verified": commits.len(),
                "transactions_verified": tx_count,
                "computed_pr": computed_pr,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Verification: OK");
            outln!("  Identity: {identity}");
            outln!("  Commits: {} verified", commits.len());
            outln!("  Transactions: {} verified", tx_count);
            outln!("  PR: {}", computed_pr);
        },
    }

    Ok(())
}

/// Whether the PG the history computed names `identity`.
fn check_pg(computed: &PrincipalGenesis, identity: &PrincipalGenesis) -> crate::Result<()> {
    use cyphr::StateDigest;
    if computed.as_multihash().matches(identity.as_multihash()) {
        return Ok(());
    }
    Err(Error::PgMismatch {
        computed: computed.to_string(),
        expected: identity.to_string(),
    })
}

/// Load identity from storage or keystore.
fn load_identity(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<CliPrincipal> {
    let store = parse_store(cli)?;
    let keystore = super::common::open_backend(cli)?;
    load_principal_from_engine(&store, &keystore, identity)
}
