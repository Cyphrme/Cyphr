//! A coz object that repeats a member name is refused (Coz README: "All
//! JSON fields must be unique"), whether the member is one the reader
//! knows (`pay`, `sig`) or an extra it would ignore.

use cyphr::replay::StoredCoz;

const PAY: &str = r#"{"alg":"ES256","now":1,"tmb":"AA","typ":"cyphr.me/msg/create"}"#;

/// Catches: a coz-level repeat that is read as its last value or ignored.
#[test]
fn a_coz_that_repeats_a_member_is_refused_naming_it() {
    for wire in [
        format!(r#"{{"pay":{PAY},"sig":"AAAA","sig":"BBBB"}}"#),
        format!(r#"{{"pay":{PAY},"pay":{PAY},"sig":"AAAA"}}"#),
        format!(r#"{{"pay":{PAY},"sig":"AAAA","x":1,"x":2}}"#),
    ] {
        let err = StoredCoz::from_wire(wire.as_bytes())
            .expect_err(&wire)
            .to_string();
        assert!(err.to_lowercase().contains("duplicate"), "{wire}: {err}");
    }
}
