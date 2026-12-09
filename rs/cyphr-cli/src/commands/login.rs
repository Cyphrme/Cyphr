//! `cyphr login`: sign in to a service (SPEC 17.2).
//!
//! The request is the one `cyphr_net::login` defines, signed through the
//! keystore's signer so the private key never leaves it. The command names
//! the audience it signed for and the peer it sent to, because a verifier's
//! verdict names its choice and a signer should see theirs.

use std::sync::Arc;

use cyphr::PrincipalGenesis;
use cyphr_net::login::{self, LoginRequest};
use cyphr_storage::verifier::EngineStore;
use serde_json::json;

use super::common::{block_on, current_timestamp, labelled_tmb, parse_or_create_store};
use crate::keystore::KeyBackend;
use crate::net::Peer;
use crate::{Cli, Error, OutputFormat};

/// The arguments of `cyphr login`.
pub struct Request<'a> {
    /// Principal Genesis, as the user spelled it.
    pub identity: &'a PrincipalGenesis,
    /// Thumbprint of the signing key.
    pub signer: &'a str,
    /// The service signed in to.
    pub audience: &'a str,
    /// A Cyphr server to post the login to; `None` prints the signed login
    /// (`--sign-only`).
    pub peer: Option<&'a str>,
    /// A file holding the service's signed challenge.
    pub challenge: Option<&'a std::path::Path>,
    /// Sign the clock instead of a challenge (`--timestamp`).
    pub timestamp: bool,
    /// The channel hash to commit to, base64url.
    pub channel_hash: Option<&'a str>,
}

/// Run `cyphr login`.
pub fn run(cli: &Cli, req: &Request<'_>) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let signer = keystore.signer(req.signer)?;

    // A login answers a challenge unless asked for the clock's time: the
    // peer's own, or a file when the login is only signed here. A peer is
    // pinned before anything is taken from it (trust on first use), and
    // believed only as the principal it pinned as.
    let peer = req
        .peer
        .map(|url| -> crate::Result<_> {
            let peer = Peer::new(url, cli.peer_timeout_secs, cli.allow_cleartext)?;
            let pins = EngineStore::new(Arc::new(parse_or_create_store(cli)?));
            let pinned = block_on(peer.pin(&pins))??;
            Ok((peer, pins, pinned))
        })
        .transpose()?;
    let challenge: Option<coz::CozJson> = match (req.challenge, &peer, req.timestamp) {
        (Some(path), ..) => {
            let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
            // A server's answer wraps it as `payload.challenge`; accept the
            // bare Coz too.
            let coz = doc
                .get("payload")
                .and_then(|p| p.get("challenge"))
                .unwrap_or(&doc);
            Some(serde_json::from_value(coz.clone())?)
        },
        (None, _, true) => None,
        (None, Some((peer, pins, pinned)), false) => Some(block_on(peer.challenge(pinned, pins))??),
        (None, None, false) => {
            return Err(Error::InvalidArgument(
                "--sign-only needs a challenge to sign: --challenge FILE, or --timestamp".into(),
            ));
        },
    };
    let channel = req
        .channel_hash
        .map(|h| {
            login::parse_handshake_hash(h).ok_or_else(|| {
                Error::InvalidArgument("--channel-hash is not `BLAKE2s:<b64ut>`".into())
            })
        })
        .transpose()?;

    let request: LoginRequest = block_on(login::sign_request(
        &signer,
        req.audience,
        req.identity,
        current_timestamp(),
        challenge.as_ref(),
        channel.as_deref(),
    ))?
    .map_err(|e| Error::Signing(e.to_string()))?;

    let out = match (&peer, req.peer) {
        (Some((peer, pins, pinned)), Some(peer_url)) => {
            let login_key: cyphr::state::TaggedDigest = labelled_tmb(&keystore, req.signer)?
                .parse()
                .map_err(|e: cyphr::Error| Error::Signing(e.to_string()))?;
            let expected = login::ExpectedToken {
                principal: req.identity,
                login_key: &login_key,
                audience: req.audience,
                now: current_timestamp(),
            };
            let token = block_on(peer.login(&request, pinned, pins, &expected))??;
            json!({"identity": req.identity, "tmb": labelled_tmb(&keystore, req.signer)?, "audience": req.audience,
                "peer": peer_url, "token": token})
        },
        _ => {
            json!({"identity": req.identity, "tmb": labelled_tmb(&keystore, req.signer)?, "audience": req.audience,
            "login": request})
        },
    };
    match cli.format {
        OutputFormat::Json => outln!("{}", serde_json::to_string_pretty(&out)?),
        OutputFormat::Table => match req.peer {
            Some(peer_url) => {
                outln!("Signed in to {peer_url} as audience {}", req.audience);
                outln!("  token: {}", out["token"].as_str().unwrap_or_default());
            },
            None => {
                // On stderr so stdout is the login alone and pipes into a request.
                eprintln!("Signed a login for audience {}", req.audience);
                outln!("{}", serde_json::to_string_pretty(&out["login"])?);
            },
        },
    }
    Ok(())
}
