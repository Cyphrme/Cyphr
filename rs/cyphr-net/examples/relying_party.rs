//! A separated relying party completing a sign-in against a running server.
//!
//! The server plays only a peer: a mirror the relying party pulls the
//! principal's chain from. The relying party is pinned to the principal's
//! genesis key and decides from what it replayed. This demo makes a fresh
//! in-memory principal, publishes its genesis commit to the server, then:
//!
//! 1. the relying party pulls the chain from the server (pinned at the genesis key);
//! 2. it issues a challenge, the principal signs it, and the relying party verifies the login
//!    against the key set it replayed and opens a session;
//! 3. the session is re-decided from the view: it stands while the pull is within the bound.
//!
//! Usage: `relying_party --server http://127.0.0.1:8080 [--audience rp.example]`

use std::process::ExitCode;
use std::time::Duration;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::principal::system_clock;
use cyphr::revoke::Cutoff;
use cyphr_net::{
    Anchor, ChallengeStore, HttpConnector, HttpOptions, PeerAddr, PinError, Pinned, PinnedPeer,
    RelyingParty, RpConfig, VerifierStore, pin,
};
use serde_json::json;

/// A verifier store that lives as long as the demo, which is a read cache
/// and no more: the one relying party it serves pins one server. A real
/// node keeps this state durably. It keeps the contract's compare-and-set.
#[derive(Default)]
struct DemoStore {
    urls: std::sync::Mutex<std::collections::BTreeMap<String, cyphr::PrincipalGenesis>>,
    at: std::sync::Mutex<std::collections::BTreeMap<cyphr::PrincipalGenesis, Pinned>>,
    deaths: std::sync::Mutex<std::collections::BTreeMap<String, Cutoff>>,
    proofs: std::sync::Mutex<
        std::collections::BTreeMap<cyphr::PrincipalGenesis, Vec<cyphr::fork::Asserted>>,
    >,
    forks: std::sync::Mutex<
        std::collections::BTreeMap<cyphr::PrincipalGenesis, std::collections::BTreeSet<Vec<u8>>>,
    >,
    overflows: std::sync::Mutex<std::collections::BTreeSet<cyphr::PrincipalGenesis>>,
    spent: std::sync::Mutex<std::collections::BTreeMap<String, i64>>,
}

fn held<T>(lock: &std::sync::Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, PinError> {
    lock.lock().map_err(|e| PinError::Store(e.to_string()))
}

impl VerifierStore for DemoStore {
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        let urls = held(&self.urls)?;
        Ok(urls
            .get(url)
            .and_then(|pg| held(&self.at).ok()?.get(pg).cloned()))
    }

    async fn position(&self, pg: &cyphr::PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        Ok(held(&self.at)?.get(pg).cloned())
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        _evidence: &[u8],
    ) -> Result<(), PinError> {
        let mut at = held(&self.at)?;
        if at.get(&to.pg) != from {
            return Err(PinError::Moved {
                url: url.to_owned(),
            });
        }
        at.insert(to.pg.clone(), to.clone());
        held(&self.urls)?.insert(url.to_owned(), to.pg.clone());
        Ok(())
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        held(&self.urls)?.remove(url);
        Ok(())
    }

    async fn cutoff(&self, tmb: &coz::Thumbprint) -> Result<Option<Cutoff>, PinError> {
        Ok(held(&self.deaths)?.get(&tmb.to_b64()).copied())
    }

    async fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        _envelope: &[u8],
    ) -> Result<(), PinError> {
        let mut deaths = held(&self.deaths)?;
        let kept = deaths.entry(tmb.to_b64()).or_insert(cutoff);
        *kept = kept.earliest(cutoff);
        Ok(())
    }

    async fn accepted(
        &self,
        pg: &cyphr::PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, PinError> {
        Ok(held(&self.proofs)?.get(pg).cloned().unwrap_or_default())
    }

    async fn accept(
        &self,
        pg: &cyphr::PrincipalGenesis,
        proof: &cyphr::resync::VerifiedResync,
    ) -> Result<(), PinError> {
        let mut proofs = held(&self.proofs)?;
        let kept = proofs.entry(pg.clone()).or_default();
        let asserted = proof.asserted();
        if !kept.contains(&asserted) {
            kept.push(asserted);
        }
        Ok(())
    }

    async fn forks(&self, pg: &cyphr::PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
        Ok(held(&self.forks)?
            .get(pg)
            .map_or_else(Vec::new, |items| items.iter().cloned().collect()))
    }

    async fn note_fork(&self, pg: &cyphr::PrincipalGenesis, item: &[u8]) -> Result<(), PinError> {
        held(&self.forks)?
            .entry(pg.clone())
            .or_default()
            .insert(item.to_vec());
        Ok(())
    }

    async fn fork_overflowed(&self, pg: &cyphr::PrincipalGenesis) -> Result<bool, PinError> {
        Ok(held(&self.overflows)?.contains(pg))
    }

    async fn note_fork_overflow(&self, pg: &cyphr::PrincipalGenesis) -> Result<(), PinError> {
        held(&self.overflows)?.insert(pg.clone());
        Ok(())
    }
}

impl ChallengeStore for DemoStore {
    async fn spend_challenge(&self, nonce: &str, until: i64) -> Result<bool, PinError> {
        let mut spent = held(&self.spent)?;
        if spent.contains_key(nonce) {
            return Ok(false);
        }
        spent.insert(nonce.to_owned(), until);
        Ok(true)
    }
}

const USAGE: &str = "usage: relying_party --server <URL> [--audience <NAME>]\n\nSigns a fresh \
                     in-memory principal in to a relying party that pulls its chain from the \
                     server at <URL>, pinned at the principal's genesis key.";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(server) = arg(&args, "--server") else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let audience = arg(&args, "--audience").unwrap_or_else(|| "rp.example".to_owned());
    match run(&server, &audience).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("sign-in failed: {why}");
            ExitCode::FAILURE
        },
    }
}

async fn run(server: &str, audience: &str) -> Result<(), String> {
    // The principal: one in-memory Ed25519 key, never stored.
    let keypair = coz::Alg::Ed25519.generate_keypair();
    let tmb = keypair
        .alg
        .compute_thumbprint(&keypair.pub_bytes)
        .ok_or("thumbprint")?;
    let now = system_clock();
    let genesis = cyphr::Key::new(
        keypair.alg.name().to_owned(),
        tmb.clone(),
        keypair.pub_bytes.clone(),
    )
    .map_err(|e| format!("genesis key: {e:?}"))?
    .with_first_seen(now);
    let signer = cyphr::signer::SoftwareSigner::new(
        keypair.alg.name(),
        &keypair.prv_bytes,
        &keypair.pub_bytes,
        &tmb,
    );
    let mut principal = cyphr::Principal::implicit(genesis.clone())
        .await
        .map_err(|e| format!("genesis: {e}"))?;
    principal
        .commit_genesis(&signer, &[], now, "cyphr.me")
        .await
        .map_err(|e| format!("genesis commit: {e}"))?;
    let pg: cyphr::PrincipalGenesis = format!("SHA-512:{}", tmb.to_b64())
        .parse()
        .map_err(|e| format!("pg: {e}"))?;

    publish(server, &pg, &principal).await?;

    let http = HttpConnector::connect(
        server.trim_end_matches('/'),
        &HttpOptions::new(Duration::from_secs(10)),
    )
    .map_err(|e| format!("server: {e}"))?;
    // The site's own challenge-signing key; this demo mints a throwaway one.
    let site = coz::Alg::Ed25519.generate_keypair();
    let config = RpConfig {
        audience: audience.to_owned(),
        issuer: std::sync::Arc::new(cyphr::signer::SoftwareSigner::new(
            site.alg.name(),
            &site.prv_bytes,
            &site.pub_bytes,
            &site.thumbprint,
        )),
        pull_age_bound: Duration::from_secs(30),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(cyphr_net::login::DEFAULT_SESSION_TTL_SECS.unsigned_abs()),
    };
    let mut rp = RelyingParty::new(
        &pg,
        Anchor::GenesisKey(genesis),
        config,
        system_clock,
        DemoStore::default(),
    );
    let peer = pin(
        &PeerAddr(server.to_owned()),
        &http,
        rp.store(),
        system_clock,
    )
    .await
    .map_err(|e| format!("pin: {e}"))?;
    rp.refresh(&[PinnedPeer {
        peer: &peer,
        connector: &http,
    }])
    .await;

    let challenge = rp.challenge().map_err(|e| e.to_string())?;
    let login = cyphr_net::login::sign_request(&signer, audience, &pg, now, Some(&challenge), None)
        .await
        .map_err(|e| e.to_string())?;

    let session = rp.sign_in(&login).await.map_err(|r| r.to_string())?;
    let trust = rp
        .check_session(&session.token)
        .map_err(|r| r.to_string())?;
    println!(
        "{}",
        json!({
            "principal": session.principal,
            "key": session.key.to_b64(),
            "session": session.token,
            "tip_commits": trust.tip.commits,
            "pull_age_secs": trust.pull_age.as_secs(),
            "principal_now_age_secs": trust.principal_now_age.map(|a| a.as_secs()),
        })
    );
    Ok(())
}

/// Push the principal's genesis commit to `server`, as any client would.
async fn publish(
    server: &str,
    pg: &cyphr::PrincipalGenesis,
    principal: &cyphr::Principal<cyphr::eml::MemoryStorage>,
) -> Result<(), String> {
    let commit = principal.commits().last().ok_or("no genesis commit")?;
    let mut txs = Vec::new();
    let mut keys = Vec::new();
    for cz in commit.iter_all_cozies() {
        txs.push(vec![
            serde_json::to_value(cz.raw()).map_err(|e| e.to_string())?,
        ]);
        if let Some(key) = cz.new_key() {
            keys.push(json!({
                "alg": key.alg(),
                "pub": Base64UrlUnpadded::encode_string(key.pub_key()),
                "tmb": key.tmb().to_b64(),
            }));
        }
    }
    let body = json!({ "principal_id": pg.to_string(), "txs": txs, "keys": keys });
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?
        .post(format!("{}/push", server.trim_end_matches('/')))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| format!("push: {e}"))?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        return Err(format!("push answered {status}: {text}"));
    }
    Ok(())
}
