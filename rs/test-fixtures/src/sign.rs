//! Signing a pay without the range check `coz::sign_json` applies.

/// Sign `pay` as `coz::sign_json` does, minus its refusal of a `now` or
/// `rvk` outside `0..=2^53-1` or not an integer: the canonical hash is
/// taken and signed directly. For tests that must put a pay no honest
/// signer produces in front of a verifier to show that it refuses it;
/// `None` for an unknown `alg`, a key that does not load, or a pay that
/// does not hash.
#[must_use]
pub fn sign_unchecked(alg: &str, prv: &[u8], pay: &[u8]) -> Option<(Vec<u8>, coz::Cad)> {
    macro_rules! by {
        ($alg:ty) => {{
            let cad = coz::canonical_hash::<$alg>(pay, None).ok()?;
            let key = coz::signing_key_from_bytes::<$alg>(prv)?;
            Some((key.sign(cad.as_bytes()), cad))
        }};
    }
    match alg {
        "ES256" => by!(coz::ES256),
        "ES384" => by!(coz::ES384),
        "ES512" => by!(coz::ES512),
        "Ed25519" => by!(coz::Ed25519),
        _ => None,
    }
}
