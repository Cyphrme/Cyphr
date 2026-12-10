//! Embedded principals through the storage engine (SPEC be0663f 10.3, 10.5,
//! 10.7, 6.2). Principal A embeds principal B by B's PR in its Key Tree and
//! a key `carol` of B signs for A.
//!
//! The engine judges a commit through B against the tip it holds of B at
//! admission and records B's PR there in the commit's manifest; replay judges
//! the admitted commit against that state, never a later one, so a restart
//! or a rebuild from blobs alone reaches what admission reached (I1).
//! Every scenario pushes real signed chains over the engine seam.

#[path = "embedded_principals/admission.rs"]
mod admission;
#[path = "embedded_principals/chains.rs"]
mod chains;
#[path = "embedded_principals/forks.rs"]
mod forks;
#[path = "embedded_principals/kept_state.rs"]
mod kept_state;
#[path = "embedded_principals/members.rs"]
mod members;
#[path = "embedded_principals/pins.rs"]
mod pins;
#[path = "embedded_principals/support.rs"]
mod support;
