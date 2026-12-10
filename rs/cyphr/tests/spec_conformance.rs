//! SPEC conformance: every normative `must` / `must not` / `never` on
//! the Levels 1-4 security path of SPEC.md (zami `be0663f`, sections 2-12,
//! 15.2, 15.8) maps to a test that fails when it breaks. The map is
//! `docs/architecture/spec-conformance.md`; this file holds the tests that
//! had no existing home, plus the map's own consistency tests (`map_*`).
//!
//! Every scenario test states the SPEC sentence it backs, the defect that
//! turns it red, and whether it is end to end. A test marked
//! `RED(<tracking id>)` is ignored on purpose: it fails today for the stated
//! behavioural defect and goes green when the named fix lands.

#[path = "spec_conformance/commit_shape.rs"]
mod commit_shape;
#[path = "spec_conformance/coz_shape.rs"]
mod coz_shape;
#[path = "spec_conformance/frozen.rs"]
mod frozen;
#[path = "spec_conformance/key_tree.rs"]
mod key_tree;
#[path = "spec_conformance/lifecycle.rs"]
mod lifecycle;
#[path = "spec_conformance/map.rs"]
mod map;
#[path = "spec_conformance/properties.rs"]
mod properties;
#[path = "spec_conformance/reuse.rs"]
mod reuse;
#[path = "spec_conformance/revoke.rs"]
mod revoke;
#[path = "spec_conformance/support.rs"]
mod support;
#[path = "spec_conformance/time.rs"]
mod time;
