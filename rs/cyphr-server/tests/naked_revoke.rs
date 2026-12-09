//! Acceptance suite for the witness naked-revoke ingest path (SPEC.md §6.4,
//! confirmed model) under the **disclosed-key** verification model.
//!
//! A **naked revoke** is a `key/revoke` coz signed *outside* a commit. Under
//! the confirmed §6.4 model a witness accepts one iff it is **self-signed** --
//! the key named by the coz's `tmb` signs its own revoke -- and thereafter
//! refuses that key GLOBALLY, by thumbprint, for every capability (login AND
//! push) and every principal that holds it. There is no principal scoping, no
//! third-party path, and no chain replay.
//!
//! ## The disclosed-key model (this suite is the source of truth)
//!
//! Verification never dereferences the global index's CONTENT. The request
//! DISCLOSES the public key; the server verifies by recomputing `tmb = H(pub)`
//! over the disclosed key and checking the signature against that SAME disclosed
//! key. The index collapses to a PRESENCE fence: `tmb` must be a key the server
//! has indexed (`Some`), but the indexed value is never read. This removes the
//! index from the truth path, closing an availability DoS: a poisoned index
//! entry (an attacker's pub stored under a victim's `tmb`) can no longer block
//! the victim's own emergency revoke, because the victim's revoke depends only
//! on the material the victim discloses.
//!
//! ### Endpoint contract
//!
//! - `POST /revoke`
//! - request body: the signed `key/revoke` coz PLUS its disclosed public key -- `{ "pay": {..},
//!   "sig": "<b64url>", "keys": [{ "alg": "..", "pub": "<b64url>" }] }`. The `keys` field is
//!   REQUIRED: a body that discloses no key is rejected (400). There is NO `principal_id` field and
//!   NO `RevokeRequest` wrapper: death is global-by-thumbprint, so no principal is named or loaded.
//! - on acceptance: a 2xx whose payload names `revoked_tmb` (no `principal_id`, no `kind`).
//!
//! ### Verification order (each a distinct rejection)
//!
//! 1. the payload parses and its `typ` is a `key/revoke`;
//! 2. `rvk` is a positive integer below 2^53-1; the timestamp value is NOT checked, so a pre-signed
//!    `rvk`=1 is valid;
//! 3. the body discloses a `keys` (else 400) and the serialized revoke is within `RVK_MAX_SIZE`;
//! 4. PRESENCE fence: `tmb` is a key this server has indexed (`Some`) -- the indexed CONTENT is
//!    never read; an unknown `tmb` is refused (400);
//! 5. BIND: the disclosed key hashes back to the named `tmb` (`tmb = H(pub)`), else 400 -- this
//!    welds the disclosed key to the named thumbprint;
//! 6. VERIFY: the signature verifies against the DISCLOSED key, else 401. A revoke signed by any
//!    key OTHER than the one `tmb` names fails here -- the entire self-signed-only rule.
//!
//! ## Why every test drives the live HTTP endpoint
//!
//! An integration-test file is one binary: a reference to a not-yet-existing
//! symbol would fail the whole binary to compile, so no test could exhibit its
//! semantic red baseline. Every test therefore goes through `build_router` + a
//! real request, and every red baseline is behavioral (a rejected accept, an
//! accepted forge, a victim's revoke blocked by a poisoned index) rather than a
//! missing symbol or a compile error.

#[path = "naked_revoke/acceptance.rs"]
mod acceptance;
#[path = "naked_revoke/ceiling.rs"]
mod ceiling;
mod common;
#[path = "naked_revoke/death.rs"]
mod death;
#[path = "naked_revoke/oversize.rs"]
mod oversize;
#[path = "naked_revoke/poisoned_index.rs"]
mod poisoned_index;
#[path = "naked_revoke/rvk.rs"]
mod rvk;
#[path = "naked_revoke/support.rs"]
mod support;
