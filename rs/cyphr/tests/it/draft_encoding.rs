//! `CozDraft::prepare` is the one place a signing pay becomes the bytes
//! that are hashed and signed. `Canonical` writes the same bytes whatever
//! order the members were built in; `AsBuilt` writes the order given
//! (receipts and tokens sign it, and their vectors fix it), after the
//! signer's `alg`, `now`, `tmb`, `typ`.
//!
//! Properties: member order never changes a `Canonical` pay (metamorphic:
//! reversing the members), and does change an `AsBuilt` one (the control
//! that the first property is not vacuous).

use coz::Thumbprint;
use cyphr::{CozDraft, PayEncoding};
use proptest::prelude::*;
use serde_json::{Map, Value};

fn fields() -> impl Strategy<Value = Vec<(String, String)>> {
    proptest::collection::btree_map("[a-z]{2,6}", "[a-zA-Z0-9]{0,6}", 2..6)
        .prop_map(|m| m.into_iter().collect())
}

fn pay_bytes(members: &[(String, String)], encoding: PayEncoding) -> Vec<u8> {
    let fields: Map<String, Value> = members
        .iter()
        .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
        .collect();
    CozDraft::new("cyphr.me/t", 1, fields, encoding)
        .prepare("Ed25519", &Thumbprint::from_bytes(vec![7; 32]))
        .expect("a draft of free members prepares")
        .pay_json()
        .to_vec()
}

proptest! {
    #[test]
    fn a_canonical_pay_does_not_depend_on_member_order(m in fields()) {
        let mut reversed = m.clone();
        reversed.reverse();
        prop_assert_eq!(
            pay_bytes(&m, PayEncoding::Canonical),
            pay_bytes(&reversed, PayEncoding::Canonical)
        );
        prop_assert_ne!(
            pay_bytes(&m, PayEncoding::AsBuilt),
            pay_bytes(&reversed, PayEncoding::AsBuilt)
        );
    }
}
