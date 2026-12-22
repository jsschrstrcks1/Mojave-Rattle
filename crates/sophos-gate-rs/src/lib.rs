#![forbid(unsafe_code)]

//! Zero-dependency pure std Rust implementation of Sophos core verification gates:
//!   - `sha256`: FIPS 180-4 SHA-256
//!   - `canonical_json`: RFC 8259 JSON parser + V8/Node-exact serializer & canonical JSON
//!   - `event_chain`: Streaming HLS/Noesis DAG verifier, Tekton receipt verifier, Mailbox hash
//!   - `leak_scan`: Linear-time Aho-Corasick multi-pattern secret leak scanner

pub mod canonical_json;
pub mod event_chain;
pub mod leak_scan;
pub mod sha256;
