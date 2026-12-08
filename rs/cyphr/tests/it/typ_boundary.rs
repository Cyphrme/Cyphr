//! Classification at the parse boundary: `CozHeader::parse` and
//! `ParsedCoz::from_pay` read a typ by its `<authority>/cyphr/...` shape
//! (SPEC 4.2, 7.3), never by a bare suffix match, and refuse a header
//! missing a required field instead of substituting a default.

use coz::{Czd, Pay, PayBuilder, Thumbprint};
use cyphr::error::Error;
use cyphr::parsed_coz::{CozHeader, ParsedCoz, typ};
use cyphr::state::HashAlg;
use serde_json::json;

// Valid alg:digest format for 32-byte SHA-256 digests
const TEST_ID: &str = "xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo";

/// A `CozJson` around `pay` with a placeholder signature; `from_pay` does not
/// verify it.
fn to_raw(pay: &Pay) -> cyphr::parsed_coz::SignedCoz {
    cyphr::parsed_coz::SignedCoz::new(&serde_json::to_vec(pay).unwrap(), &[0; 64]).unwrap()
}

/// `CozHeader::parse` rejects a coz missing `typ`, `tmb` or `now`, and a
/// non-object `pay`, instead of substituting a default. Signed scenarios
/// only ever feed the parser well-formed headers.
#[test]
fn coz_header_parse_rejects_missing_fields_and_non_objects() {
    let tmb = Thumbprint::from_bytes(vec![0xAA; 32]);
    let typ = "cyphr.me/cyphr/key/create";
    let cases = [
        PayBuilder::new().alg("ES256").now(1000).tmb(tmb.clone()),
        PayBuilder::new().typ(typ).alg("ES256").now(1000),
        PayBuilder::new().typ(typ).alg("ES256").tmb(tmb),
    ];
    for pay in cases {
        let value = serde_json::to_value(pay.build()).unwrap();
        assert!(matches!(
            CozHeader::parse(&value),
            Err(Error::MalformedPayload)
        ));
    }
    assert!(matches!(
        CozHeader::parse(&serde_json::json!("not an object")),
        Err(Error::MalformedPayload)
    ));
}

#[test]
fn parse_unknown_typ_fails() {
    let pay = PayBuilder::new()
        .typ("cyphr.me/unknown/action")
        .alg("ES256")
        .now(1000)
        .tmb(Thumbprint::from_bytes(vec![0xAA; 32]))
        .build();

    let czd = Czd::from_bytes(vec![0; 32]);
    let result = ParsedCoz::from_pay(&pay, czd, HashAlg::Sha256, to_raw(&pay));

    assert!(matches!(result, Err(Error::MalformedPayload)));
}

/// Backs the typ-classification boundary (SPEC 4.2: typ is
/// `<authority>/cyphr/...`). Defect that turns it red: classification by
/// bare `ends_with`, so a typ whose last segment merely ends in the
/// suffix text (`.../xcyphr/key/create`) is read as `key/create`. No
/// signed scenario reaches every spoof shape cheaply. A lying
/// implementation that special-cases one spoof string, or that adds the
/// boundary to `is_key_introducing` only, is caught by the other test.
/// Mutation: `is_key_introducing` using `ends_with` with no `/` boundary.
#[test]
fn typ_boundary_key_introducing_requires_slash_before_suffix() {
    for spoof in [
        "cyphr.me/xcyphr/key/create",
        "cyphr.me/xcyphr/key/replace",
        "evilcyphr/key/create",
        "a.b/Xcyphr/key/replace",
    ] {
        assert!(
            !typ::is_key_introducing(spoof),
            "{spoof} was classified as key-introducing"
        );
    }
    for ok in ["cyphr.me/cyphr/key/create", "a.b/cyphr/key/replace"] {
        assert!(typ::is_key_introducing(ok), "control: {ok} must classify");
    }
}

/// Backs SPEC §7.3: the bare `cyphr/<noun>/<verb>` (protocol as
/// authority) is a valid typ, while an empty authority
/// (`/cyphr/key/create`) is not. Turns red if the boundary check
/// refuses the bare form or accepts the empty authority.
#[test]
fn typ_boundary_bare_protocol_form_accepted_empty_authority_refused() {
    assert!(typ::is_key_introducing("cyphr/key/create"));
    assert!(typ::is_key_introducing("cyphr/key/replace"));
    assert!(!typ::is_key_introducing("/cyphr/key/create"));
    assert!(!typ::is_key_introducing("/cyphr/key/replace"));
    assert!(typ::has_suffix("cyphr/key/revoke", typ::KEY_REVOKE));
    assert!(!typ::has_suffix("/cyphr/key/revoke", typ::KEY_REVOKE));
}

/// Same boundary at the parse site (`ParsedCoz::from_pay`, which every
/// applied coz passes through). Each spoofed typ carries a well-formed
/// `id` so the only reason to refuse it is the typ; the genuine typ with
/// the same payload is the control and must parse to the same kind.
/// Turns red if a spoofed suffix parses as `KeyCreate`, `KeyDelete` or
/// `KeyReplace`. Only the three kinds needing nothing but `id` are
/// exercised: the others could be refused for a missing field, which
/// would make the assertion hold by construction. Mutation: `parse_kind` matching by bare
/// `ends_with`.
#[test]
fn typ_boundary_spoofed_suffix_does_not_parse_as_a_key_coz() {
    for suffix in [typ::KEY_CREATE, typ::KEY_DELETE, typ::KEY_REPLACE] {
        let parse = |typ_str: String| {
            let mut pay = PayBuilder::new()
                .typ(typ_str)
                .alg("ES256")
                .now(1000)
                .tmb(Thumbprint::from_bytes(vec![0xAA; 32]))
                .build();
            pay.extra.insert("id".into(), json!(TEST_ID));
            let czd = Czd::from_bytes(vec![0; 32]);
            ParsedCoz::from_pay(&pay, czd, HashAlg::Sha256, to_raw(&pay))
        };
        parse(format!("cyphr.me/{suffix}"))
            .unwrap_or_else(|e| panic!("control: genuine {suffix} must parse: {e:?}"));
        let spoof = parse(format!("cyphr.me/x{suffix}"));
        assert!(
            matches!(spoof, Err(Error::MalformedPayload)),
            "x{suffix} parsed: {spoof:?}"
        );
    }
}
