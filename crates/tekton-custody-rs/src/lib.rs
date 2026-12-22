#![forbid(unsafe_code)]

//! `tekton-custody-rs` — Pure-std Rust enforcement of Tekton custody invariants.
//!
//! Zero external crates; `#![forbid(unsafe_code)]`. Soli Deo Gloria.

pub mod canonical_json;
pub mod lease;
pub mod mailbox_fence;
pub mod receipt_ledger;
pub mod sha256;
