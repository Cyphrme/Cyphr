//! Cyphr CLI - Reference implementation for the Cyphr identity protocol.

use std::process::ExitCode;

use clap::Parser;
use commands::verifier::{self, Inputs};
use cyphr_cli::{Cli, Commands, Exit, GossipCommands, OutputFormat, commands};

fn main() -> ExitCode {
    let cli = Cli::parse();

    let json = matches!(cli.format, OutputFormat::Json);
    let outcome = run_on_runtime(cli).and_then(|exit| {
        cyphr_cli::output::finish()?;
        Ok(exit)
    });
    let exit = match outcome {
        Ok(exit) => exit,
        Err(e) => {
            if json {
                // One object on the last stderr line, switchable on `error.kind`.
                let obj =
                    serde_json::json!({"error": {"kind": e.kind(), "message": e.to_string()}});
                eprintln!("{obj}");
            } else {
                eprintln!("error: {e}");
            }
            return ExitCode::FAILURE;
        },
    };

    match exit {
        Exit::Clean => ExitCode::SUCCESS,
        Exit::Unclean => ExitCode::FAILURE,
    }
}

/// Build the process's one runtime and run the command on a blocking
/// thread of it; see [`commands::common::block_on`].
fn run_on_runtime(cli: Cli) -> cyphr_cli::Result<Exit> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::task::spawn_blocking(move || run(cli))
            .await
            .map_err(|e| std::io::Error::other(format!("command task failed: {e}")))?
    })
}

/// Run the command; the three that report a verdict return its exit, the rest
/// end clean when they end at all.
fn run(cli: Cli) -> cyphr_cli::Result<Exit> {
    let clean = |done: cyphr_cli::Result<()>| done.map(|()| Exit::Clean);
    match &cli.command {
        Commands::Init {
            algo,
            key,
            keys,
            genesis_commit,
        } => clean(commands::init::run(
            &cli,
            algo.name(),
            key.as_deref(),
            keys.as_deref(),
            *genesis_commit,
        )),
        Commands::Upgrade { identity } => clean(commands::init::upgrade(&cli, identity)),
        Commands::Key { command } => clean(commands::key::run(&cli, command)),
        Commands::Tx { command } => clean(commands::tx::run(&cli, command)),
        Commands::Data { command } => clean(commands::data::run(&cli, command)),
        Commands::Inspect { identity } => clean(commands::inspect::run(&cli, identity)),
        Commands::Export { identity, output } => {
            clean(commands::io::export(&cli, identity, output))
        },
        Commands::Import { input } => clean(commands::io::import(&cli, input)),
        Commands::Push {
            identity,
            peer,
            assert_local,
        } => commands::network::push(&cli, identity, peer, *assert_local),
        Commands::Login {
            identity,
            signer,
            audience,
            peer,
            sign_only: _,
            challenge,
            timestamp,
            channel_hash,
        } => clean(commands::login::run(
            &cli,
            &commands::login::Request {
                identity,
                signer,
                audience,
                peer: peer.as_deref(),
                challenge: challenge.as_deref(),
                timestamp: *timestamp,
                channel_hash: channel_hash.as_deref(),
            },
        )),
        Commands::Resync {
            identity,
            peer,
            signer,
        } => clean(commands::network::resync(
            &cli,
            identity,
            peer,
            signer.as_deref(),
        )),
        Commands::Fetch {
            identity,
            peer,
            trust_remote,
        } => clean(commands::network::fetch(
            &cli,
            identity,
            peer,
            *trust_remote,
        )),
        Commands::Verify {
            identity,
            peer,
            anchor,
            choices,
            freshness_secs,
        } => verifier::verify(
            &cli,
            &Inputs {
                identity,
                peers: peer,
                anchor: anchor.as_deref(),
                choices: choices.as_deref(),
                freshness: *freshness_secs,
            },
        ),
        Commands::Watch {
            identity,
            peer,
            anchor,
            choices,
            freshness_secs,
            interval_secs,
            rounds,
        } => clean(verifier::watch(
            &cli,
            &Inputs {
                identity,
                peers: peer,
                anchor: anchor.as_deref(),
                choices: choices.as_deref(),
                freshness: *freshness_secs,
            },
            *interval_secs,
            *rounds,
        )),
        Commands::Audit {
            identity,
            peer,
            anchor,
            choices,
            freshness_secs,
        } => verifier::audit(
            &cli,
            &Inputs {
                identity,
                peers: peer,
                anchor: anchor.as_deref(),
                choices: choices.as_deref(),
                freshness: *freshness_secs,
            },
        ),
        Commands::Unpin { peer } => clean(verifier::unpin(&cli, peer)),
        Commands::Recover {
            identity,
            head,
            reason,
            clear,
        } => {
            let action = match (clear, head) {
                (true, _) => Ok(verifier::Recover::Clear),
                (false, Some(head)) => Ok(verifier::Recover::Choose {
                    head,
                    reason: reason.as_deref(),
                }),
                (false, None) => Err(cyphr_cli::Error::InvalidArgument(
                    "recover needs --head or --clear".into(),
                )),
            };
            clean(action.and_then(|action| verifier::recover(&cli, identity, &action)))
        },
        Commands::Gossip { command } => clean(match command {
            GossipCommands::Export { identity, file } => verifier::export(&cli, identity, file),
            GossipCommands::Import {
                identity,
                file,
                anchor,
            } => verifier::import(&cli, identity, file, anchor.as_deref()),
        }),
    }
}
