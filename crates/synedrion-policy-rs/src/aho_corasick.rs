#![forbid(unsafe_code)]
//! Linear-time O(N) Aho-Corasick DFA over byte sequences.
//!
//! Each state has a dense 256-entry transition table so scanning a buffer of length N
//! executes exactly one indexed table load per input byte with zero backtracking.

use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcMatch {
    pub pattern_id: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug)]
pub struct AhoCorasickDfa {
    /// Flattened transition table: `trans[state * 256 + byte]` -> next state.
    trans: Vec<u32>,
    /// For each state, the longest matching `(pattern_id, pattern_len)` ending at this state.
    /// We also keep a secondary output link list for overlapping patterns if needed.
    best_output: Vec<Option<(usize, usize)>>,
    num_states: usize,
}

impl AhoCorasickDfa {
    pub fn build(patterns: &[Vec<u8>]) -> Self {
        let mut trans: Vec<u32> = vec![0; 256];
        let mut trie_child: Vec<[u32; 256]> = vec![[u32::MAX; 256]];
        let mut best_output: Vec<Option<(usize, usize)>> = vec![None];

        for (pat_id, pat) in patterns.iter().enumerate() {
            if pat.is_empty() {
                continue;
            }
            let mut state = 0usize;
            for &b in pat {
                let next = trie_child[state][b as usize];
                if next == u32::MAX {
                    let new_state = trie_child.len() as u32;
                    trie_child[state][b as usize] = new_state;
                    trie_child.push([u32::MAX; 256]);
                    trans.extend_from_slice(&[0u32; 256]);
                    best_output.push(None);
                    state = new_state as usize;
                } else {
                    state = next as usize;
                }
            }
            let pat_len = pat.len();
            match best_output[state] {
                Some((_, existing_len)) if existing_len >= pat_len => {}
                _ => best_output[state] = Some((pat_id, pat_len)),
            }
        }

        let num_states = trie_child.len();
        let mut fail = vec![0u32; num_states];
        let mut queue = VecDeque::new();

        // Depth-1 states from root (state 0).
        for b in 0..256usize {
            let child = trie_child[0][b];
            if child != u32::MAX {
                trans[b] = child;
                fail[child as usize] = 0;
                queue.push_back(child as usize);
            } else {
                trans[b] = 0;
            }
        }

        // BFS to complete failure links and full DFA transitions.
        while let Some(u) = queue.pop_front() {
            let f = fail[u] as usize;
            // Inherit longest match from failure state if u has no longer direct match.
            if let Some((f_id, f_len)) = best_output[f] {
                match best_output[u] {
                    Some((_, u_len)) if u_len >= f_len => {}
                    _ => best_output[u] = Some((f_id, f_len)),
                }
            }

            let u_base = u * 256;
            let f_base = f * 256;
            for b in 0..256usize {
                let child = trie_child[u][b];
                if child != u32::MAX {
                    trans[u_base + b] = child;
                    fail[child as usize] = trans[f_base + b];
                    queue.push_back(child as usize);
                } else {
                    trans[u_base + b] = trans[f_base + b];
                }
            }
        }

        Self {
            trans,
            best_output,
            num_states,
        }
    }

    pub fn num_states(&self) -> usize {
        self.num_states
    }

    /// Scan `haystack` in O(N) time, invoking `on_match` for every state hit.
    #[inline]
    pub fn scan<F>(&self, haystack: &[u8], mut on_match: F)
    where
        F: FnMut(AcMatch),
    {
        if self.num_states <= 1 {
            return;
        }
        let trans = self.trans.as_slice();
        let outputs = self.best_output.as_slice();
        let mut state = 0usize;
        for (i, &b) in haystack.iter().enumerate() {
            state = trans[(state << 8) | (b as usize)] as usize;
            if let Some((pattern_id, pat_len)) = outputs[state] {
                let end = i + 1;
                let start = end - pat_len;
                on_match(AcMatch {
                    pattern_id,
                    start,
                    end,
                });
            }
        }
    }
}
