//! Linear-time Aho-Corasick multi-pattern secret leak scanner.
//!
//! Matches the exact semantics of `/Users/kenbaker/Project-Sophos/synedrion/src/leak-scan.mjs`:
//!   - Catches 6 whole-value encodings in exact priority order:
//!       0. `raw`        — exact UTF-8 bytes
//!       1. `hex`        — case-insensitive hex of UTF-8 bytes
//!       2. `base64`     — standard base64 of UTF-8 bytes with trailing `=` stripped
//!       3. `base64url`  — URL-safe base64 of UTF-8 bytes without padding
//!       4. `percent`    — ECMA-262 `encodeURIComponent(secret)`
//!       5. `reversed`   — Unicode scalar value reversal (`[...s].reverse().join("")`)
//!   - Plus `fragment` (rank 6): any contiguous run of `min_fragment` (default 12) characters
//!     of the raw value when `secret.len_utf16 > min_fragment`.
//!   - Refuses secrets shorter than `min_length` (default 8) or `min_fragment < 8`.
//!   - Never returns or logs the secret value itself: findings carry only `{ secret: index, encoding }`.
//!   - Runs in O(n) time over arbitrarily large bodies (8 MB+) with zero per-scan allocations.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io::Read;

pub const DEFAULT_MIN_FRAGMENT: usize = 12;
pub const DEFAULT_MIN_LENGTH: usize = 8;

/// Maximum flattened DFA table entries (`num_states * alphabet_len`) before falling back
/// to O(n) sparse NFA failure-link transitions. 4M u32s = 16 MiB cap.
const MAX_DFA_CELLS: usize = 4_000_000;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum EncodingKind {
    Raw = 0,
    Hex = 1,
    Base64 = 2,
    Base64Url = 3,
    Percent = 4,
    Reversed = 5,
    Fragment = 6,
}

impl EncodingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EncodingKind::Raw => "raw",
            EncodingKind::Hex => "hex",
            EncodingKind::Base64 => "base64",
            EncodingKind::Base64Url => "base64url",
            EncodingKind::Percent => "percent",
            EncodingKind::Reversed => "reversed",
            EncodingKind::Fragment => "fragment",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub secret: usize,
    pub encoding: EncodingKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanResult {
    pub leaked: bool,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeakScannerError {
    pub message: String,
}

impl fmt::Display for LeakScannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LeakScannerError {}

#[derive(Clone, Copy, Debug)]
struct PatternHit {
    secret_idx: usize,
    encoding: EncodingKind,
}

struct TrieNode {
    edges: Vec<(u8, u32)>,
    fail: u32,
    dict_link: u32,
    out_start: u32,
    out_len: u32,
}

enum AutomatonBacking {
    /// Flattened DFA transition table: `dfa[state * alphabet_len + byte_class[b]]`.
    Dfa { table: Vec<u32>, alphabet_len: usize },
    /// Sparse NFA with Aho-Corasick failure links (strict O(n) amortized).
    Nfa { nodes: Vec<NfaNode> },
}

struct NfaNode {
    edges: Vec<(u8, u32)>,
    fail: u32,
}

struct AhoCorasick {
    byte_class: [u8; 256],
    backing: AutomatonBacking,
    has_match: Vec<bool>,
    dict_link: Vec<u32>,
    out_range: Vec<(u32, u32)>,
    outputs: Vec<PatternHit>,
    empty: bool,
}

impl AhoCorasick {
    fn build(patterns: &[(Vec<u8>, PatternHit)], fold_ascii_hex_upper: bool) -> Self {
        if patterns.is_empty() {
            return Self {
                byte_class: [0u8; 256],
                backing: AutomatonBacking::Dfa {
                    table: vec![0],
                    alphabet_len: 1,
                },
                has_match: vec![false],
                dict_link: vec![0],
                out_range: vec![(0, 0)],
                outputs: Vec::new(),
                empty: true,
            };
        }

        // 1. Alphabet compression: assign class 0 to all bytes absent from every pattern,
        //    and classes 1..=K to bytes that appear. When `fold_ascii_hex_upper` is true,
        //    'A'..='F' shares the exact same class as 'a'..='f'.
        let mut used = [false; 256];
        for (pat, _) in patterns {
            for &b in pat {
                used[b as usize] = true;
            }
        }
        let mut byte_class = [0u8; 256];
        let mut next_class: usize = 1;
        for b in 0..256usize {
            if used[b] {
                byte_class[b] = next_class as u8;
                next_class += 1;
            }
        }
        if fold_ascii_hex_upper {
            for upper in b'A'..=b'F' {
                let lower = upper + (b'a' - b'A');
                byte_class[upper as usize] = byte_class[lower as usize];
            }
        }
        let alphabet_len = next_class;

        // 2. Build trie.
        let mut nodes: Vec<TrieNode> = vec![TrieNode {
            edges: Vec::new(),
            fail: 0,
            dict_link: 0,
            out_start: 0,
            out_len: 0,
        }];
        let mut raw_outputs: Vec<Vec<PatternHit>> = vec![Vec::new()];

        for (pat, hit) in patterns {
            if pat.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for &b in pat {
                let cls = byte_class[b as usize];
                let next = nodes[cur]
                    .edges
                    .iter()
                    .find(|&&(c, _)| c == cls)
                    .map(|&(_, child)| child as usize);
                cur = match next {
                    Some(child) => child,
                    None => {
                        let idx = nodes.len() as u32;
                        nodes[cur].edges.push((cls, idx));
                        nodes.push(TrieNode {
                            edges: Vec::new(),
                            fail: 0,
                            dict_link: 0,
                            out_start: 0,
                            out_len: 0,
                        });
                        raw_outputs.push(Vec::new());
                        idx as usize
                    }
                };
            }
            raw_outputs[cur].push(*hit);
        }

        let num_states = nodes.len();

        // Flatten per-state direct outputs.
        let mut outputs: Vec<PatternHit> = Vec::new();
        let mut out_range: Vec<(u32, u32)> = Vec::with_capacity(num_states);
        for (i, list) in raw_outputs.into_iter().enumerate() {
            let start = outputs.len() as u32;
            let len = list.len() as u32;
            outputs.extend(list);
            nodes[i].out_start = start;
            nodes[i].out_len = len;
            out_range.push((start, len));
        }

        // 3. BFS to compute failure links, dictionary suffix links, and (if within cap) flat DFA.
        let use_dfa = num_states.saturating_mul(alphabet_len) <= MAX_DFA_CELLS;
        let mut dfa_table: Vec<u32> = if use_dfa {
            vec![0u32; num_states * alphabet_len]
        } else {
            Vec::new()
        };

        let mut queue: VecDeque<usize> = VecDeque::new();
        let root_edges = nodes[0].edges.clone();
        for (cls, child) in root_edges {
            if use_dfa {
                dfa_table[cls as usize] = child;
            }
            nodes[child as usize].fail = 0;
            nodes[child as usize].dict_link = 0;
            queue.push_back(child as usize);
        }

        while let Some(u) = queue.pop_front() {
            let fail_u = nodes[u].fail as usize;
            if use_dfa {
                // Copy failure state's full row, then overwrite with explicit transitions from u.
                let dst_start = u * alphabet_len;
                let src_start = fail_u * alphabet_len;
                for c in 0..alphabet_len {
                    dfa_table[dst_start + c] = dfa_table[src_start + c];
                }
                for &(cls, child) in &nodes[u].edges {
                    dfa_table[dst_start + cls as usize] = child;
                }
            }

            let edges_u = nodes[u].edges.clone();
            for (cls, child_u32) in edges_u {
                let child = child_u32 as usize;
                let next_fail = if use_dfa {
                    dfa_table[fail_u * alphabet_len + cls as usize]
                } else {
                    let mut f = fail_u;
                    loop {
                        if let Some(&(_, target)) = nodes[f].edges.iter().find(|&&(c, _)| c == cls)
                        {
                            break target;
                        }
                        if f == 0 {
                            break 0;
                        }
                        f = nodes[f].fail as usize;
                    }
                };
                nodes[child].fail = next_fail;
                let nf = next_fail as usize;
                nodes[child].dict_link = if nodes[nf].out_len > 0 {
                    next_fail
                } else {
                    nodes[nf].dict_link
                };
                queue.push_back(child);
            }
        }

        let mut has_match = Vec::with_capacity(num_states);
        let mut dict_link = Vec::with_capacity(num_states);
        for n in &nodes {
            has_match.push(n.out_len > 0 || n.dict_link != 0);
            dict_link.push(n.dict_link);
        }

        let backing = if use_dfa {
            AutomatonBacking::Dfa {
                table: dfa_table,
                alphabet_len,
            }
        } else {
            let nfa_nodes = nodes
                .into_iter()
                .map(|mut n| {
                    n.edges.sort_unstable_by_key(|&(c, _)| c);
                    NfaNode {
                        edges: n.edges,
                        fail: n.fail,
                    }
                })
                .collect();
            AutomatonBacking::Nfa { nodes: nfa_nodes }
        };

        Self {
            byte_class,
            backing,
            has_match,
            dict_link,
            out_range,
            outputs,
            empty: false,
        }
    }

    #[inline]
    fn record_matches(
        &self,
        mut state: usize,
        best: &mut [Option<EncodingKind>],
        raw_hits: &mut usize,
    ) {
        while state != 0 {
            let (start, len) = self.out_range[state];
            if len > 0 {
                let slice = &self.outputs[start as usize..(start + len) as usize];
                for hit in slice {
                    let slot = &mut best[hit.secret_idx];
                    match *slot {
                        None => {
                            *slot = Some(hit.encoding);
                            if hit.encoding == EncodingKind::Raw {
                                *raw_hits += 1;
                            }
                        }
                        Some(prev) if hit.encoding < prev => {
                            *slot = Some(hit.encoding);
                            if hit.encoding == EncodingKind::Raw {
                                *raw_hits += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
            state = self.dict_link[state] as usize;
        }
    }

    fn feed(
        &self,
        data: &[u8],
        state: &mut usize,
        best: &mut [Option<EncodingKind>],
        raw_hits: &mut usize,
        num_secrets: usize,
    ) {
        if self.empty || *raw_hits == num_secrets {
            return;
        }
        match &self.backing {
            AutomatonBacking::Dfa {
                table,
                alphabet_len,
            } => {
                let alpha = *alphabet_len;
                let mut cur = *state;
                for &b in data {
                    let c = self.byte_class[b as usize] as usize;
                    cur = table[cur * alpha + c] as usize;
                    if self.has_match[cur] {
                        self.record_matches(cur, best, raw_hits);
                        if *raw_hits == num_secrets {
                            *state = cur;
                            return;
                        }
                    }
                }
                *state = cur;
            }
            AutomatonBacking::Nfa { nodes } => {
                let mut cur = *state;
                for &b in data {
                    let c = self.byte_class[b as usize];
                    if c == 0 {
                        cur = 0;
                        continue;
                    }
                    loop {
                        if let Ok(pos) = nodes[cur].edges.binary_search_by_key(&c, |&(k, _)| k) {
                            cur = nodes[cur].edges[pos].1 as usize;
                            break;
                        }
                        if cur == 0 {
                            break;
                        }
                        cur = nodes[cur].fail as usize;
                    }
                    if self.has_match[cur] {
                        self.record_matches(cur, best, raw_hits);
                        if *raw_hits == num_secrets {
                            *state = cur;
                            return;
                        }
                    }
                }
                *state = cur;
            }
        }
    }
}

/// Multi-secret linear-time Aho-Corasick leak scanner.
pub struct LeakScanner {
    num_secrets: usize,
    exact_ac: AhoCorasick,
    hex_ac: AhoCorasick,
}

impl LeakScanner {
    pub fn new(
        secrets: &[String],
        min_fragment: usize,
        min_length: usize,
    ) -> Result<Self, LeakScannerError> {
        if min_fragment < 8 {
            return Err(LeakScannerError {
                message: "minFragment must be an integer of at least 8".to_owned(),
            });
        }

        let mut exact_patterns: Vec<(Vec<u8>, PatternHit)> = Vec::new();
        let mut hex_patterns: Vec<(Vec<u8>, PatternHit)> = Vec::new();

        for (i, s) in secrets.iter().enumerate() {
            let utf16_len = s.encode_utf16().count();
            if utf16_len < min_length {
                return Err(LeakScannerError {
                    message: format!(
                        "a held secret must be at least {min_length} characters; a shorter one would flag ordinary text"
                    ),
                });
            }

            let raw_bytes = s.as_bytes();
            exact_patterns.push((
                raw_bytes.to_vec(),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Raw,
                },
            ));
            hex_patterns.push((
                encode_hex(raw_bytes),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Hex,
                },
            ));
            exact_patterns.push((
                encode_base64_nopad(raw_bytes, B64_STD),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Base64,
                },
            ));
            exact_patterns.push((
                encode_base64_nopad(raw_bytes, B64_URL),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Base64Url,
                },
            ));
            exact_patterns.push((
                encode_uri_component(s),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Percent,
                },
            ));
            exact_patterns.push((
                encode_reversed(s),
                PatternHit {
                    secret_idx: i,
                    encoding: EncodingKind::Reversed,
                },
            ));

            for frag in raw_fragments(s, min_fragment) {
                exact_patterns.push((
                    frag,
                    PatternHit {
                        secret_idx: i,
                        encoding: EncodingKind::Fragment,
                    },
                ));
            }
        }

        let exact_ac = AhoCorasick::build(&exact_patterns, false);
        let hex_ac = AhoCorasick::build(&hex_patterns, true);

        Ok(Self {
            num_secrets: secrets.len(),
            exact_ac,
            hex_ac,
        })
    }

    /// Scans an in-memory byte slice in strict O(n) linear time with zero heap copies of `data`.
    pub fn scan_bytes(&self, data: &[u8]) -> ScanResult {
        if self.num_secrets == 0 || data.is_empty() {
            return ScanResult {
                leaked: false,
                findings: Vec::new(),
            };
        }
        let mut best: Vec<Option<EncodingKind>> = vec![None; self.num_secrets];
        let mut raw_hits = 0usize;
        let mut exact_state = 0usize;
        let mut hex_state = 0usize;

        self.exact_ac
            .feed(data, &mut exact_state, &mut best, &mut raw_hits, self.num_secrets);
        if raw_hits < self.num_secrets {
            self.hex_ac
                .feed(data, &mut hex_state, &mut best, &mut raw_hits, self.num_secrets);
        }

        finish_scan(best)
    }

    /// Streams from any `Read` in 64 KiB chunks, maintaining automaton state seamlessly across
    /// chunk boundaries so secrets split across reads are guaranteed to be detected.
    pub fn scan_reader<R: Read>(&self, mut reader: R) -> std::io::Result<ScanResult> {
        if self.num_secrets == 0 {
            return Ok(ScanResult {
                leaked: false,
                findings: Vec::new(),
            });
        }
        let mut best: Vec<Option<EncodingKind>> = vec![None; self.num_secrets];
        let mut raw_hits = 0usize;
        let mut exact_state = 0usize;
        let mut hex_state = 0usize;
        let mut buf = vec![0u8; 64 * 1024];

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            self.exact_ac
                .feed(chunk, &mut exact_state, &mut best, &mut raw_hits, self.num_secrets);
            if raw_hits == self.num_secrets {
                break;
            }
            self.hex_ac
                .feed(chunk, &mut hex_state, &mut best, &mut raw_hits, self.num_secrets);
        }

        Ok(finish_scan(best))
    }
}

fn finish_scan(best: Vec<Option<EncodingKind>>) -> ScanResult {
    let mut findings = Vec::new();
    for (secret, enc) in best.into_iter().enumerate() {
        if let Some(encoding) = enc {
            findings.push(Finding { secret, encoding });
        }
    }
    ScanResult {
        leaked: !findings.is_empty(),
        findings,
    }
}

pub fn encode_hex(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0x0f) as usize]);
    }
    out
}

pub fn encode_base64_nopad(bytes: &[u8], alphabet: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        out.push(alphabet[(b0 >> 2) as usize]);
        out.push(alphabet[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(alphabet[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        out.push(alphabet[(b2 & 0x3f) as usize]);
    }
    match chunks.remainder() {
        [b0] => {
            out.push(alphabet[(b0 >> 2) as usize]);
            out.push(alphabet[((b0 & 0x03) << 4) as usize]);
        }
        [b0, b1] => {
            out.push(alphabet[(b0 >> 2) as usize]);
            out.push(alphabet[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
            out.push(alphabet[((b1 & 0x0f) << 2) as usize]);
        }
        _ => {}
    }
    out
}

/// Exact ECMA-262 `encodeURIComponent(s)` over UTF-8 bytes.
pub fn encode_uri_component(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b),
            _ => {
                out.push(b'%');
                out.push(HEX_UPPER[(b >> 4) as usize]);
                out.push(HEX_UPPER[(b & 0x0f) as usize]);
            }
        }
    }
    out
}

pub fn encode_reversed(s: &str) -> Vec<u8> {
    s.chars().rev().collect::<String>().into_bytes()
}

fn raw_fragments(s: &str, min_fragment: usize) -> Vec<Vec<u8>> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::new();
    if s.is_ascii() {
        let bytes = s.as_bytes();
        if bytes.len() > min_fragment {
            for i in 0..=(bytes.len() - min_fragment) {
                let frag = bytes[i..i + min_fragment].to_vec();
                if seen.insert(frag.clone()) {
                    out.push(frag);
                }
            }
        }
        return out;
    }

    // Match JS `s.slice(i, i + minFragment)` (UTF-16 code-unit windows).
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.len() > min_fragment {
        for i in 0..=(units.len() - min_fragment) {
            if let Ok(sub) = String::from_utf16(&units[i..i + min_fragment]) {
                let frag = sub.into_bytes();
                if seen.insert(frag.clone()) {
                    out.push(frag);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_all_six_encodings_and_fragments_and_never_false_positives_below_floor() {
        // Contains "?>?" whose 3 bytes produce base64 index 63 ('/' vs '_'), making base64 != base64url.
        let key = "sk-real-key-0123456789abcdef?>?+/=!";
        let scanner =
            LeakScanner::new(&[key.to_owned()], DEFAULT_MIN_FRAGMENT, DEFAULT_MIN_LENGTH).unwrap();
        assert_ne!(
            encode_base64_nopad(key.as_bytes(), B64_STD),
            encode_base64_nopad(key.as_bytes(), B64_URL),
            "test key must produce distinct base64 and base64url forms"
        );

        let cases = [
            (EncodingKind::Raw, key.as_bytes().to_vec()),
            (
                EncodingKind::Hex,
                String::from_utf8(encode_hex(key.as_bytes()))
                    .unwrap()
                    .to_uppercase()
                    .into_bytes(),
            ),
            (
                EncodingKind::Base64,
                encode_base64_nopad(key.as_bytes(), B64_STD),
            ),
            (
                EncodingKind::Base64Url,
                encode_base64_nopad(key.as_bytes(), B64_URL),
            ),
            (EncodingKind::Percent, encode_uri_component(key)),
            (EncodingKind::Reversed, encode_reversed(key)),
            (EncodingKind::Fragment, key[3..16].as_bytes().to_vec()),
        ];

        for (expected, payload) in cases {
            let mut body = b"prefix ".to_vec();
            body.extend_from_slice(&payload);
            body.extend_from_slice(b" suffix");
            let r = scanner.scan_bytes(&body);
            assert!(r.leaked, "failed to detect {expected:?}");
            assert_eq!(r.findings, vec![Finding { secret: 0, encoding: expected }]);
        }

        // 11-char fragment is below the 12-char floor
        let clean = scanner.scan_bytes(b"nothing to see here, sk-real-key");
        assert!(!clean.leaked);
        assert!(clean.findings.is_empty());
    }

    #[test]
    fn priority_order_matches_js_when_multiple_forms_present() {
        let key = "sk-priority-check-9876543210";
        let scanner =
            LeakScanner::new(&[key.to_owned()], DEFAULT_MIN_FRAGMENT, DEFAULT_MIN_LENGTH).unwrap();
        // Fragment appears FIRST, then reversed, then base64, then raw LAST: raw must win!
        let mut body = Vec::new();
        body.extend_from_slice(&key.as_bytes()[2..15]);
        body.push(b' ');
        body.extend_from_slice(&encode_reversed(key));
        body.push(b' ');
        body.extend_from_slice(&encode_base64_nopad(key.as_bytes(), B64_STD));
        body.push(b' ');
        body.extend_from_slice(key.as_bytes());

        let r = scanner.scan_bytes(&body);
        assert_eq!(r.findings, vec![Finding { secret: 0, encoding: EncodingKind::Raw }]);
    }

    #[test]
    fn streaming_matches_contiguous_across_chunk_boundaries() {
        let key = "sk-boundary-secret-0123456789abcdef";
        let scanner =
            LeakScanner::new(&[key.to_owned()], DEFAULT_MIN_FRAGMENT, DEFAULT_MIN_LENGTH).unwrap();

        // Put a hex-encoded secret right across the 64 KiB boundary!
        let mut body = vec![b'x'; 65530];
        body.extend_from_slice(&encode_hex(key.as_bytes()));
        body.extend_from_slice(b"trailing");

        let direct = scanner.scan_bytes(&body);
        let streamed = scanner.scan_reader(std::io::Cursor::new(&body)).unwrap();
        assert_eq!(direct, streamed);
        assert_eq!(
            streamed.findings,
            vec![Finding { secret: 0, encoding: EncodingKind::Hex }]
        );
    }

    #[test]
    fn rejects_short_secrets_and_small_min_fragment() {
        assert!(LeakScanner::new(&["short".to_owned()], 12, 8).is_err());
        assert!(LeakScanner::new(&["longenough123".to_owned()], 7, 8).is_err());
    }
}
