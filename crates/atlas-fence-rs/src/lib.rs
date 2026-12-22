#![forbid(unsafe_code)]
//! atlas-fence-rs: zero-dependency pure-std Rust security boundary CLI for Atlas.
//!
//! Subcommands:
//! - `fence-check`: UL-121 untrusted-content fence sanitizer & breakout detector
//! - `net-guard`: fail-closed SSRF URL & IP validator
//! - `static-csp-check`: HTML & `_headers` CSP/XSS validator
//!
//! Soli Deo Gloria.

pub mod csp;
pub mod fence;
pub mod json;
pub mod net_guard;
