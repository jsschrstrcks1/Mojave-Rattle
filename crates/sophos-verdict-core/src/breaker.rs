//! Safe Rust runtime implementation of Tack-Room Progress Circuit Breaker
//! (`Project-Sophos/sophos/src/tack-room/breaker.mjs`).
//!
//! Monotonic idle counter:
//! - Novel successful `read_file`/`list_dir`/`search` -> `"evidence"`
//! - Novel content hash for `write_file` at a path -> `"artifact"`
//! - Novel output hash for `run_tests` -> `"test"`
//! - `finish` -> `"decision"`
//! - Identical repeated call never resets `idle`; stops iff `idle >= patience`.

use mojave_ir::receipt::sha256_hex;
use serde_json::{Value as JsonValue, json};
use std::collections::{HashMap, HashSet};

pub const DEFAULT_PATIENCE: usize = 4;

/// One tool call observed inside a turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerCall {
    pub name: String,
    pub args: String,
    pub ok: bool,
    pub output: String,
}

/// Output of one `turn()` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnOutcome {
    pub progress: Vec<&'static str>,
    pub stop: bool,
    pub idle: usize,
}

impl TurnOutcome {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "progress": self.progress,
            "stop": self.stop,
        })
    }
}

/// Progress circuit breaker matching `createBreaker()` in `breaker.mjs`.
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    patience: usize,
    seen_args: HashSet<String>,
    seen_content: HashMap<Option<String>, HashSet<String>>,
    seen_tests: HashSet<String>,
    idle: usize,
    signals: Vec<Vec<&'static str>>,
}

impl CircuitBreaker {
    pub fn new(patience: usize) -> Result<Self, &'static str> {
        if patience < 1 {
            return Err("breaker patience must be a positive integer");
        }
        Ok(Self {
            patience,
            seen_args: HashSet::new(),
            seen_content: HashMap::new(),
            seen_tests: HashSet::new(),
            idle: 0,
            signals: Vec::new(),
        })
    }

    pub fn idle(&self) -> usize {
        self.idle
    }

    pub fn patience(&self) -> usize {
        self.patience
    }

    pub fn signals(&self) -> &[Vec<&'static str>] {
        &self.signals
    }

    /// Process one turn of tool calls matching `breaker.mjs` line-for-line.
    pub fn turn(&mut self, calls: &[BreakerCall]) -> TurnOutcome {
        let mut kinds: Vec<&'static str> = Vec::new();
        for c in calls {
            let key = format!("{}:{}", c.name, c.args);
            let is_read = matches!(c.name.as_str(), "read_file" | "list_dir" | "search");
            if is_read && c.ok && !self.seen_args.contains(&key) {
                kinds.push("evidence");
            }
            if c.name == "write_file" && c.ok {
                let parsed: JsonValue = serde_json::from_str(&c.args).unwrap_or(json!({}));
                let content = match parsed.get("content") {
                    None | Some(JsonValue::Null) => String::new(),
                    Some(JsonValue::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                };
                let path_key: Option<String> = parsed.get("path").map(|v| match v {
                    JsonValue::String(s) => format!("s:{s}"),
                    other => format!("j:{other}"),
                });
                let h = sha256_hex(content.as_bytes());
                let entry = self.seen_content.entry(path_key).or_default();
                if entry.insert(h) {
                    kinds.push("artifact");
                }
            }
            if c.name == "run_tests" && c.ok {
                let h = sha256_hex(c.output.as_bytes());
                if self.seen_tests.insert(h) {
                    kinds.push("test");
                }
            }
            if c.name == "finish" {
                kinds.push("decision");
            }
            self.seen_args.insert(key);
        }

        if kinds.is_empty() {
            self.idle = self
                .idle
                .checked_add(1)
                .expect("breaker idle counter overflow");
        } else {
            self.idle = 0;
        }
        self.signals.push(kinds.clone());
        TurnOutcome {
            progress: kinds,
            stop: self.idle >= self.patience,
            idle: self.idle,
        }
    }
}

/// Parse a `BreakerCall` from JSON (`{ name, args, ok, output }`).
pub fn parse_breaker_call(val: &JsonValue) -> BreakerCall {
    let name = val
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let args = match val.get("args") {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Null) | None => "undefined".to_string(),
        Some(other) => other.to_string(),
    };
    let ok = val.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
    let output = match val.get("output") {
        None | Some(JsonValue::Null) => String::new(),
        Some(JsonValue::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    BreakerCall {
        name,
        args,
        ok,
        output,
    }
}
