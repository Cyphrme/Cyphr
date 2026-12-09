//! `WireError::refusal` is the one classification of a wire defect: a
//! refusal the core states as a protocol error (a core rule, a key that is
//! not its `tmb`, a shape that is no commit) is `Protocol` and keeps its
//! kind; every other defect, a pay header failure included, is `Malformed`.

use cyphr::Error;
use cyphr::replay::{Refusal, ShapeError, WireError};

#[test]
fn core_rules_keep_their_kind() {
    assert!(matches!(
        WireError::Protocol(Error::UnknownAlg).refusal(),
        Refusal::Protocol(Error::UnknownAlg)
    ));
    assert!(matches!(
        WireError::Key(Error::TmbMismatch).refusal(),
        Refusal::Protocol(Error::TmbMismatch)
    ));
    assert!(matches!(
        WireError::Shape(ShapeError::CommitNotLast).refusal(),
        Refusal::Protocol(Error::CommitNotLast)
    ));
}

#[test]
fn a_header_failure_and_unreadable_blobs_are_malformed() {
    for e in [
        WireError::Header(Error::DuplicatePayMember),
        WireError::NotJson,
        WireError::BadSig,
        WireError::KeyFields,
        WireError::EmptyBundle,
        WireError::StrayKey { tmb: "t".into() },
    ] {
        let shown = e.to_string();
        match e.refusal() {
            Refusal::Malformed(back) => assert_eq!(back.to_string(), shown),
            Refusal::Protocol(p) => panic!("{shown} classified as protocol: {p:?}"),
        }
    }
}
