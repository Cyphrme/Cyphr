//! The types the gossip module is built from, as the frame names them
//! (`cyphr_net::gossip`): `PeerAddr` is what configuration yields, `Peer`
//! is what every fetch takes, `Attested` is the only form in which a peer's
//! claim can reach a verdict, and `PinError::IdentityChanged` is the loud
//! error for a peer whose identity changed, naming the URL, the recorded
//! genesis and the offered one.
//!
//! Node K3, "Gossip is signed", "The seams". Assumed field types, to be
//! confirmed with the architect: `PeerAddr(String)`, `Peer.url: String`,
//! `PinError::IdentityChanged` fields `url: String`, `pinned` and
//! `offered: PrincipalGenesis`, and a `Display` on `PinError`.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::gossip::{Attested, Peer, PeerAddr, PinError};

fn pg(b: u8) -> cyphr::PrincipalGenesis {
    format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[b; 32]))
        .parse()
        .expect("labelled id")
}

/// Claim: a peer is named by its URL until it is pinned, and the pinned
/// form carries the genesis; the attested wrapper carries who signed, the
/// statement's `now` and the value, and nothing else.
///
/// Turns red while `cyphr_net::gossip` does not offer these.
#[test]
fn a_peer_is_an_address_until_it_is_pinned_and_an_answer_is_attested() {
    let addr = PeerAddr("https://peer.example".to_owned());
    let peer = Peer {
        url: addr.0.clone(),
        pg: pg(1),
    };
    assert_eq!(peer.url, "https://peer.example");
    let answer = Attested {
        by: coz::Thumbprint::from_bytes(vec![9; 32]),
        now: Some(1_700_000_000),
        value: 7_u8,
    };
    assert_eq!(answer.value, 7);
    assert_eq!(answer.now, Some(1_700_000_000));
    assert_eq!(answer.by.as_bytes(), &[9; 32]);
}

/// Claim: the identity-changed error names the URL, the recorded genesis
/// and the offered one, so an operator can see which peer changed to what.
///
/// Turns red if any of the three is missing from its message.
#[test]
fn an_identity_change_names_the_url_and_both_genesis_ids() {
    let err = PinError::IdentityChanged {
        url: "https://peer.example".to_owned(),
        pinned: pg(1),
        offered: pg(2),
    };
    let text = err.to_string();
    for part in [
        "https://peer.example".to_owned(),
        pg(1).to_string(),
        pg(2).to_string(),
    ] {
        assert!(text.contains(&part), "{part} missing from: {text}");
    }
}
