//! The fork rule's inputs cannot state what no commit is: a commit with no
//! signer, a commit above position 0 with no parent, a commit at position
//! 0 with one. Each is refused where the value is built, so the rule never
//! has to read such a commit.
//!
//! One table: each row is built through `Authorship::from_parts` and
//! `Held::new`, the two doors a stored or constructed commit comes in by,
//! and names the refusal it must meet (`None`: the commit is built).

use cyphr::fork::{Authorship, ForkInputError, Held, Parent, Via};
use test_fixtures::fork::{digest, tmb};

#[test]
fn a_commit_no_commit_can_be_is_refused_where_it_is_built() {
    let rows: [(&str, u64, bool, bool, Option<ForkInputError>); 5] = [
        ("a signed genesis commit", 0, false, true, None),
        ("a signed commit over its parent", 3, true, true, None),
        (
            "no signers",
            3,
            true,
            false,
            Some(ForkInputError::NoSigners),
        ),
        (
            "above position 0 with no parent",
            3,
            false,
            true,
            Some(ForkInputError::GenesisAbovePositionZero { position: 3 }),
        ),
        (
            "a parent at position 0",
            0,
            true,
            true,
            Some(ForkInputError::ParentAtPositionZero),
        ),
    ];
    for (name, position, parent, signed, want) in rows {
        let signers = if signed { vec![tmb("k")] } else { vec![] };
        let parent = if parent {
            Parent::After(digest("p"))
        } else {
            Parent::Genesis
        };
        let got = Authorship::from_parts(signers, vec![], Via::Direct)
            .and_then(|a| Held::new(position, digest("c"), parent, digest("q"), a))
            .err();
        assert_eq!(got, want, "{name}");
    }
}
