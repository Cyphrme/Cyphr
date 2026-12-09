//! The verifier's state file keeps its bytes: a peer's standing is written
//! as one of five lowercase words, so a file written by one build reads in
//! the next and a rewrite changes nothing.

use cyphr_cli::state::PeerSeen;

/// Claim: each standing a peer can have reads and writes back as the same
/// bytes. Turns red if a standing is renamed, re-cased, or written in
/// another shape than a bare string.
#[test]
fn a_peer_standing_keeps_its_stored_bytes() {
    for standing in ["current", "extended", "behind", "forked", "failed"] {
        let stored = format!(
            r#"{{"answered_at":5,"asked_at":6,"standing":"{standing}","detail":null}}"#
        );
        let read: PeerSeen = serde_json::from_str(&stored).expect("the stored bytes read");
        assert_eq!(serde_json::to_string(&read).expect("write"), stored);
    }
}
