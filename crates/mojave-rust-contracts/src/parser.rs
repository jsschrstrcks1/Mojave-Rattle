//! Rust contract annotation parser, expression AST, purity checker, and spec sanity analyzer.
//!
//! Extracts household Rattle-style contract annotations from Rust line/doc comments:
//! - `//@ rattle::pure`
//! - `//@ rattle::requires(<expr>)`
//! - `//@ rattle::ensures(<expr>)`
//! - `//@ rattle::invariant(<expr>)`
//! - `//@ rattle::state_enum(<Name>: V1, V2, ...)`
//! - `//@ rattle::theorem(<name>: <lhs> == <rhs>)`

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Exact byte offsets and 1-based line/column position in the Rust source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub column: u32,
}

impl Span {
    pub fn from_bytes(source: &str, start: usize, end: usize) -> Self {
        let clamped_start = start.min(source.len());
        let clamped_end = end.min(source.len()).max(clamped_start);
        let (line, column) = line_col(source, clamped_start);
        Span {
            start: clamped_start as u32,
            end: clamped_end as u32,
            line,
            column,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "column": self.column,
        })
    }
}

/// Compute 1-based (line, column) for a byte offset in `source`.
pub fn line_col(source: &str, byte: usize) -> (u32, u32) {
    let end = byte.min(source.len());
    let mut line = 1u32;
    let mut line_start = 0usize;
    for (i, b) in source.as_bytes()[..end].iter().enumerate() {
        if *b == b'\n' {
            line += 1;
            line_start = i + 1;
        }
    }
    (line, (end - line_start) as u32 + 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserDiagnosticKind {
    ParseError,
    ContractContradiction,
    VacuousContract,
    PurityViolation,
}

impl ParserDiagnosticKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParserDiagnosticKind::ParseError => "ParseError",
            ParserDiagnosticKind::ContractContradiction => "ContractContradiction",
            ParserDiagnosticKind::VacuousContract => "VacuousContract",
            ParserDiagnosticKind::PurityViolation => "PurityViolation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParserDiagnostic {
    pub kind: ParserDiagnosticKind,
    pub message: String,
    pub span: Span,
}

impl ParserDiagnostic {
    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "message": self.message,
            "start": self.span.start,
            "end": self.span.end,
            "line": self.span.line,
            "column": self.span.column,
        })
    }
}

/// Parsed expression AST shared between contract sanity analysis and AnTT lowering.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Expr {
    BoolLit(bool),
    IntLit(i64),
    Var(String),
    EnumVariant {
        enum_name: String,
        variant: String,
    },
    Call {
        func: String,
        args: Vec<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    If {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub body: Expr,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pattern {
    EnumVariant { enum_name: String, variant: String },
    BoolLit(bool),
    IntLit(i64),
    Wildcard,
    Var(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnaryOp {
    Not,
    Neg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BinOp {
    Implies,
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractKind {
    Pure,
    Requires {
        expr_text: String,
        expr: Option<Expr>,
    },
    Ensures {
        expr_text: String,
        expr: Option<Expr>,
    },
    Invariant {
        expr_text: String,
        expr: Option<Expr>,
    },
    StateEnum {
        name: String,
        variants: Vec<String>,
    },
    Theorem {
        name: String,
        binders: Vec<(String, String)>,
        lhs_text: String,
        rhs_text: String,
        lhs: Option<Expr>,
        rhs: Option<Expr>,
    },
}

impl ContractKind {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ContractKind::Pure => "pure",
            ContractKind::Requires { .. } => "requires",
            ContractKind::Ensures { .. } => "ensures",
            ContractKind::Invariant { .. } => "invariant",
            ContractKind::StateEnum { .. } => "state_enum",
            ContractKind::Theorem { .. } => "theorem",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractAnnotation {
    pub kind: ContractKind,
    pub span: Span,
    pub raw: String,
}

impl ContractAnnotation {
    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind.kind_name(),
            "raw": self.raw,
            "span": self.span.to_json(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateEnumDecl {
    pub name: String,
    pub variants: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TheoremDecl {
    pub name: String,
    pub binders: Vec<(String, String)>,
    pub lhs_text: String,
    pub rhs_text: String,
    pub lhs: Expr,
    pub rhs: Expr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamSpec {
    pub name: String,
    pub ty: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustFunction {
    pub name: String,
    pub is_unsafe_fn: bool,
    pub unsafe_kw_span: Option<Span>,
    pub params: Vec<ParamSpec>,
    pub return_type: Option<String>,
    pub sig_span: Span,
    pub body_span: Span,
    pub body_source: String,
    pub is_pure: bool,
    pub requires: Vec<ContractAnnotation>,
    pub ensures: Vec<ContractAnnotation>,
    pub invariants: Vec<ContractAnnotation>,
}

impl RustFunction {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "is_pure": self.is_pure,
            "is_unsafe_fn": self.is_unsafe_fn,
            "params": self.params.iter().map(|p| json!({"name": p.name, "ty": p.ty})).collect::<Vec<_>>(),
            "return_type": self.return_type,
            "sig_span": self.sig_span.to_json(),
            "body_span": self.body_span.to_json(),
            "requires_count": self.requires.len(),
            "ensures_count": self.ensures.len(),
            "invariants_count": self.invariants.len(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct ParsedModule {
    pub annotations: Vec<ContractAnnotation>,
    pub state_enums: Vec<StateEnumDecl>,
    pub theorems: Vec<TheoremDecl>,
    pub module_invariants: Vec<ContractAnnotation>,
    pub functions: Vec<RustFunction>,
    pub diagnostics: Vec<ParserDiagnostic>,
    pub has_rust_tests: bool,
}

impl ParsedModule {
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }

    pub fn has_spec_errors(&self) -> bool {
        self.diagnostics.iter().any(|d| {
            matches!(
                d.kind,
                ParserDiagnosticKind::ParseError
                    | ParserDiagnosticKind::ContractContradiction
                    | ParserDiagnosticKind::VacuousContract
            )
        })
    }

    pub fn has_purity_violations(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.kind == ParserDiagnosticKind::PurityViolation)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "annotation_count": self.annotations.len(),
            "annotations": self.annotations.iter().map(ContractAnnotation::to_json).collect::<Vec<_>>(),
            "state_enums": self.state_enums.iter().map(|e| json!({
                "name": e.name,
                "variants": e.variants,
                "span": e.span.to_json(),
            })).collect::<Vec<_>>(),
            "theorems": self.theorems.iter().map(|t| json!({
                "name": t.name,
                "binders": t.binders.iter().map(|(n, ty)| json!({"name": n, "ty": ty})).collect::<Vec<_>>(),
                "lhs": t.lhs_text,
                "rhs": t.rhs_text,
                "span": t.span.to_json(),
            })).collect::<Vec<_>>(),
            "functions": self.functions.iter().map(RustFunction::to_json).collect::<Vec<_>>(),
            "has_rust_tests": self.has_rust_tests,
            "diagnostics": self.diagnostics.iter().map(ParserDiagnostic::to_json).collect::<Vec<_>>(),
        })
    }
}

// ============================================================================
// Lightweight Rust lexical scanner (comments, strings, raw strings, tokens)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum RustTokKind {
    Ident(String),
    Symbol(String),
    LineComment(String),
    AttrHash,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Semi,
    Comma,
    Colon,
    ColonColon,
    Arrow,
    Other,
}

#[derive(Clone, Debug)]
struct RustTok {
    kind: RustTokKind,
    start: usize,
    end: usize,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn lex_rust(source: &str, base_offset: usize) -> Vec<RustTok> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = source[start..i].trim_end_matches('\r').to_string();
            let trimmed_end = start + text.len();
            out.push(RustTok {
                kind: RustTokKind::LineComment(text),
                start: base_offset + start,
                end: base_offset + trimmed_end,
            });
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                i = len;
            }
            continue;
        }
        // Raw string literal: r"..." / r#"..."# / br"..." / br#"..."#
        if (b == b'r' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'r'))
            && let Some(end_pos) = try_skip_raw_string(bytes, i)
        {
            out.push(RustTok {
                kind: RustTokKind::Other,
                start: base_offset + i,
                end: base_offset + end_pos,
            });
            i = end_pos;
            continue;
        }
        // Byte string literal: b"..."
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'"' {
            let start = i;
            i += 2;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push(RustTok {
                kind: RustTokKind::Other,
                start: base_offset + start,
                end: base_offset + i,
            });
            continue;
        }
        // Normal string literal
        if b == b'"' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push(RustTok {
                kind: RustTokKind::Other,
                start: base_offset + start,
                end: base_offset + i,
            });
            continue;
        }
        // Char literal vs lifetime
        if b == b'\'' {
            let start = i;
            if let Some(end_pos) = try_skip_char_literal(bytes, i) {
                out.push(RustTok {
                    kind: RustTokKind::Other,
                    start: base_offset + start,
                    end: base_offset + end_pos,
                });
                i = end_pos;
                continue;
            }
            // Lifetime like 'a
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            out.push(RustTok {
                kind: RustTokKind::Other,
                start: base_offset + start,
                end: base_offset + i,
            });
            continue;
        }
        // Identifier
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            out.push(RustTok {
                kind: RustTokKind::Ident(source[start..i].to_string()),
                start: base_offset + start,
                end: base_offset + i,
            });
            continue;
        }
        // Multi-char punctuation
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            out.push(RustTok {
                kind: RustTokKind::ColonColon,
                start: base_offset + i,
                end: base_offset + i + 2,
            });
            i += 2;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            out.push(RustTok {
                kind: RustTokKind::Arrow,
                start: base_offset + i,
                end: base_offset + i + 2,
            });
            i += 2;
            continue;
        }
        let start = i;
        i += 1;
        let kind = match b {
            b'#' => RustTokKind::AttrHash,
            b'{' => RustTokKind::LBrace,
            b'}' => RustTokKind::RBrace,
            b'(' => RustTokKind::LParen,
            b')' => RustTokKind::RParen,
            b'[' => RustTokKind::LBracket,
            b']' => RustTokKind::RBracket,
            b';' => RustTokKind::Semi,
            b',' => RustTokKind::Comma,
            b':' => RustTokKind::Colon,
            _ => RustTokKind::Symbol((b as char).to_string()),
        };
        out.push(RustTok {
            kind,
            start: base_offset + start,
            end: base_offset + i,
        });
    }

    out
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start;
    if bytes[i] == b'b' {
        i += 1;
    }
    if i >= len || bytes[i] != b'r' {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < len && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= len || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < len {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && i + 1 + matched < len && bytes[i + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(len)
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 2 >= len || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Escaped char literal: '\n', '\x7f', '\u{1234}'
        let mut j = start + 2;
        if j < len {
            j += 1;
        }
        while j < len && j <= start + 12 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            if bytes[j] == b'\n' {
                return None;
            }
            j += 1;
        }
        None
    } else {
        // Single UTF-8 scalar followed by '\''
        let s = std::str::from_utf8(&bytes[start + 1..]).ok()?;
        let ch = s.chars().next()?;
        let next_idx = start + 1 + ch.len_utf8();
        if next_idx < len && bytes[next_idx] == b'\'' {
            Some(next_idx + 1)
        } else {
            None
        }
    }
}

// ============================================================================
// Expression parser (shared with lower.rs)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExprTok {
    Ident(String),
    Int(i64),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Colon,
    ColonColon,
    FatArrow,
    Semi,
    Bang,
    AndAnd,
    OrOr,
    Implies,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
}

fn tokenize_expr(input: &str) -> Result<Vec<ExprTok>, String> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments inside function bodies
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            toks.push(ExprTok::Ident(input[start..i].to_string()));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            let cleaned: String = input[start..i].chars().filter(|c| *c != '_').collect();
            let val = cleaned
                .parse::<i64>()
                .map_err(|_| format!("integer literal out of range: `{cleaned}`"))?;
            toks.push(ExprTok::Int(val));
            continue;
        }
        // Three-char operators
        if i + 2 < len && &bytes[i..i + 3] == b"==>" {
            toks.push(ExprTok::Implies);
            i += 3;
            continue;
        }
        // Two-char operators
        if i + 1 < len {
            let two = &bytes[i..i + 2];
            let matched = match two {
                b"::" => Some(ExprTok::ColonColon),
                b"=>" => Some(ExprTok::FatArrow),
                b"&&" => Some(ExprTok::AndAnd),
                b"||" => Some(ExprTok::OrOr),
                b"==" => Some(ExprTok::EqEq),
                b"!=" => Some(ExprTok::BangEq),
                b"<=" => Some(ExprTok::Le),
                b">=" => Some(ExprTok::Ge),
                _ => None,
            };
            if let Some(tok) = matched {
                toks.push(tok);
                i += 2;
                continue;
            }
        }
        let single = match b {
            b'(' => ExprTok::LParen,
            b')' => ExprTok::RParen,
            b'{' => ExprTok::LBrace,
            b'}' => ExprTok::RBrace,
            b',' => ExprTok::Comma,
            b':' => ExprTok::Colon,
            b';' => ExprTok::Semi,
            b'!' => ExprTok::Bang,
            b'<' => ExprTok::Lt,
            b'>' => ExprTok::Gt,
            b'+' => ExprTok::Plus,
            b'-' => ExprTok::Minus,
            b'*' => ExprTok::Star,
            _ => return Err(format!("unexpected character `{}` in expression", b as char)),
        };
        toks.push(single);
        i += 1;
    }
    Ok(toks)
}

struct ExprParser {
    toks: Vec<ExprTok>,
    pos: usize,
}

impl ExprParser {
    fn new(toks: Vec<ExprTok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> Option<&ExprTok> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&ExprTok> {
        self.toks.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<ExprTok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &ExprTok) -> Result<(), String> {
        match self.next() {
            Some(ref t) if t == expected => Ok(()),
            other => Err(format!("expected `{expected:?}`, found `{other:?}`")),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_implies()
    }

    fn parse_implies(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_or()?;
        if matches!(self.peek(), Some(ExprTok::Implies)) {
            self.next();
            let rhs = self.parse_implies()?;
            return Ok(Expr::Binary {
                op: BinOp::Implies,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(ExprTok::OrOr)) {
            self.next();
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_cmp()?;
        while matches!(self.peek(), Some(ExprTok::AndAnd)) {
            self.next();
            let rhs = self.parse_cmp()?;
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_add()?;
        let op = match self.peek() {
            Some(ExprTok::EqEq) => Some(BinOp::Eq),
            Some(ExprTok::BangEq) => Some(BinOp::Ne),
            Some(ExprTok::Lt) => Some(BinOp::Lt),
            Some(ExprTok::Le) => Some(BinOp::Le),
            Some(ExprTok::Gt) => Some(BinOp::Gt),
            Some(ExprTok::Ge) => Some(BinOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let rhs = self.parse_add()?;
            return Ok(Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(ExprTok::Plus) => Some(BinOp::Add),
                Some(ExprTok::Minus) => Some(BinOp::Sub),
                _ => None,
            };
            let Some(op) = op else { break };
            self.next();
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        while matches!(self.peek(), Some(ExprTok::Star)) {
            self.next();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op: BinOp::Mul,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(ExprTok::Bang) => {
                self.next();
                let inner = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(inner),
                })
            }
            Some(ExprTok::Minus) => {
                self.next();
                let inner = self.parse_unary()?;
                if let Expr::IntLit(n) = inner {
                    Ok(Expr::IntLit(-n))
                } else {
                    Ok(Expr::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(inner),
                    })
                }
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(ExprTok::LParen) => {
                self.next();
                let inner = self.parse_expr()?;
                self.expect(&ExprTok::RParen)?;
                Ok(inner)
            }
            Some(ExprTok::Int(n)) => {
                self.next();
                Ok(Expr::IntLit(n))
            }
            Some(ExprTok::Ident(ref s)) if s == "true" => {
                self.next();
                Ok(Expr::BoolLit(true))
            }
            Some(ExprTok::Ident(ref s)) if s == "false" => {
                self.next();
                Ok(Expr::BoolLit(false))
            }
            Some(ExprTok::Ident(ref s)) if s == "return" => {
                self.next();
                let expr = self.parse_expr()?;
                if matches!(self.peek(), Some(ExprTok::Semi)) {
                    self.next();
                }
                Ok(expr)
            }
            Some(ExprTok::Ident(ref s)) if s == "if" => self.parse_if(),
            Some(ExprTok::Ident(ref s)) if s == "match" => self.parse_match(),
            Some(ExprTok::Ident(name)) => {
                self.next();
                if matches!(self.peek(), Some(ExprTok::ColonColon)) {
                    self.next();
                    let Some(ExprTok::Ident(variant)) = self.next() else {
                        return Err(format!("expected variant name after `{name}::`"));
                    };
                    Ok(Expr::EnumVariant {
                        enum_name: name,
                        variant,
                    })
                } else if matches!(self.peek(), Some(ExprTok::LParen)) {
                    self.next();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(ExprTok::RParen)) {
                        loop {
                            args.push(self.parse_expr()?);
                            if matches!(self.peek(), Some(ExprTok::Comma)) {
                                self.next();
                                if matches!(self.peek(), Some(ExprTok::RParen)) {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&ExprTok::RParen)?;
                    Ok(Expr::Call { func: name, args })
                } else {
                    Ok(Expr::Var(name))
                }
            }
            Some(ExprTok::LBrace) => self.parse_block_expr(),
            other => Err(format!("unexpected token `{other:?}` in expression")),
        }
    }

    fn parse_block_expr(&mut self) -> Result<Expr, String> {
        self.expect(&ExprTok::LBrace)?;
        let expr = self.parse_expr()?;
        if matches!(self.peek(), Some(ExprTok::Semi)) {
            self.next();
        }
        self.expect(&ExprTok::RBrace)?;
        Ok(expr)
    }

    fn parse_if(&mut self) -> Result<Expr, String> {
        self.next(); // consume `if`
        let cond = self.parse_expr()?;
        let then_branch = self.parse_block_expr()?;
        match self.peek() {
            Some(ExprTok::Ident(s)) if s == "else" => {
                self.next();
                let else_branch = match self.peek() {
                    Some(ExprTok::Ident(s)) if s == "if" => self.parse_if()?,
                    _ => self.parse_block_expr()?,
                };
                Ok(Expr::If {
                    cond: Box::new(cond),
                    then_branch: Box::new(then_branch),
                    else_branch: Box::new(else_branch),
                })
            }
            _ => Err("`if` expression in pure function must have an `else` branch".to_string()),
        }
    }

    fn parse_match(&mut self) -> Result<Expr, String> {
        self.next(); // consume `match`
        let scrutinee = self.parse_expr()?;
        self.expect(&ExprTok::LBrace)?;
        let mut arms = Vec::new();
        while !matches!(self.peek(), Some(ExprTok::RBrace) | None) {
            let pattern = self.parse_pattern()?;
            self.expect(&ExprTok::FatArrow)?;
            let body = self.parse_expr()?;
            if matches!(self.peek(), Some(ExprTok::Comma)) {
                self.next();
            }
            arms.push(MatchArm { pattern, body });
        }
        self.expect(&ExprTok::RBrace)?;
        if arms.is_empty() {
            return Err("`match` expression has no arms".to_string());
        }
        Ok(Expr::Match {
            scrutinee: Box::new(scrutinee),
            arms,
        })
    }

    fn parse_pattern(&mut self) -> Result<Pattern, String> {
        match self.peek().cloned() {
            Some(ExprTok::Ident(ref s)) if s == "_" => {
                self.next();
                Ok(Pattern::Wildcard)
            }
            Some(ExprTok::Ident(ref s)) if s == "true" => {
                self.next();
                Ok(Pattern::BoolLit(true))
            }
            Some(ExprTok::Ident(ref s)) if s == "false" => {
                self.next();
                Ok(Pattern::BoolLit(false))
            }
            Some(ExprTok::Int(n)) => {
                self.next();
                Ok(Pattern::IntLit(n))
            }
            Some(ExprTok::Ident(name)) => {
                self.next();
                if matches!(self.peek(), Some(ExprTok::ColonColon)) {
                    self.next();
                    let Some(ExprTok::Ident(variant)) = self.next() else {
                        return Err(format!("expected variant name after `{name}::` in pattern"));
                    };
                    Ok(Pattern::EnumVariant {
                        enum_name: name,
                        variant,
                    })
                } else {
                    Ok(Pattern::Var(name))
                }
            }
            other => Err(format!("unsupported pattern `{other:?}`")),
        }
    }
}

/// Parse a contract expression or pure Rust body expression into an `Expr` AST.
pub fn parse_expr(input: &str) -> Result<Expr, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty expression".to_string());
    }
    let toks = tokenize_expr(trimmed)?;
    if toks.is_empty() {
        return Err("empty expression".to_string());
    }
    let mut parser = ExprParser::new(toks);
    let expr = parser.parse_expr()?;
    if matches!(parser.peek(), Some(ExprTok::Semi)) {
        parser.next();
    }
    if parser.pos != parser.toks.len() {
        return Err(format!(
            "unexpected trailing token `{:?}`",
            parser.peek_at(0)
        ));
    }
    Ok(expr)
}

// ============================================================================
// Directive parsing (`//@ rattle::...`)
// ============================================================================

fn extract_rattle_directive(comment_text: &str) -> Option<&str> {
    let rest = if let Some(s) = comment_text.strip_prefix("///@") {
        s
    } else if let Some(s) = comment_text.strip_prefix("//!@") {
        s
    } else if let Some(s) = comment_text.strip_prefix("//@") {
        s
    } else {
        return None;
    };
    let trimmed = rest.trim();
    trimmed.strip_prefix("rattle::")
}

fn split_directive_call(directive: &str) -> Result<(&str, Option<&str>), String> {
    if let Some(open) = directive.find('(') {
        let name = directive[..open].trim();
        let after = &directive[open + 1..];
        let Some(close) = after.rfind(')') else {
            return Err(format!("unclosed `(` in `rattle::{directive}`"));
        };
        if !after[close + 1..].trim().is_empty() {
            return Err(format!(
                "unexpected trailing text after `)` in `rattle::{directive}`"
            ));
        }
        Ok((name, Some(after[..close].trim())))
    } else {
        Ok((directive.trim(), None))
    }
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && is_ident_start(bytes[0])
        && bytes[1..].iter().all(|b| is_ident_continue(*b))
}

/// Split a theorem body on top-level `==` (not inside parens, not `!=`, `<=`, `>=`, `==>`).
fn split_top_level_eq(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + 1 < len {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 && bytes[i + 1] == b'=' => {
                // Exclude `==>` and `===`
                let next_is_gt_or_eq =
                    i + 2 < len && (bytes[i + 2] == b'>' || bytes[i + 2] == b'=');
                let prev_is_bang_lt_gt_eq = i > 0
                    && matches!(bytes[i - 1], b'!' | b'<' | b'>' | b'=');
                if !next_is_gt_or_eq && !prev_is_bang_lt_gt_eq {
                    return Some((s[..i].trim(), s[i + 2..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parse optional `forall x: T, y: U, <body>` prefix on a theorem body.
fn parse_theorem_binders(body: &str) -> Result<(Vec<(String, String)>, &str), String> {
    let trimmed = body.trim();
    let Some(rest) = trimmed
        .strip_prefix("forall")
        .filter(|r| r.starts_with(char::is_whitespace))
    else {
        return Ok((Vec::new(), trimmed));
    };
    let mut binders = Vec::new();
    let mut cursor = rest.trim_start();
    loop {
        let Some(comma_idx) = cursor.find(',') else {
            return Err("expected `,` after `forall` binder in theorem".to_string());
        };
        let segment = cursor[..comma_idx].trim();
        let Some((var_name, ty_name)) = segment.split_once(':') else {
            return Err(format!(
                "expected `name: Type` in `forall` binder, found `{segment}`"
            ));
        };
        let var_name = var_name.trim();
        let ty_name = ty_name.trim();
        if !is_valid_ident(var_name) || !is_valid_ident(ty_name) {
            return Err(format!(
                "invalid identifier in `forall` binder `{segment}`"
            ));
        }
        binders.push((var_name.to_string(), ty_name.to_string()));
        cursor = cursor[comma_idx + 1..].trim_start();
        // Check if another `ident: Type,` follows before the equality expression
        let next_looks_like_binder = cursor
            .find(',')
            .map(|c| {
                let seg = cursor[..c].trim();
                !seg.contains("==")
                    && seg
                        .split_once(':')
                        .map(|(v, t)| is_valid_ident(v.trim()) && is_valid_ident(t.trim()))
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if !next_looks_like_binder {
            break;
        }
    }
    Ok((binders, cursor))
}

fn parse_directive(
    directive: &str,
    raw: String,
    span: Span,
    diagnostics: &mut Vec<ParserDiagnostic>,
) -> Option<ContractAnnotation> {
    let (name, arg) = match split_directive_call(directive) {
        Ok(pair) => pair,
        Err(msg) => {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::ParseError,
                message: msg,
                span,
            });
            return None;
        }
    };

    match name {
        "pure" => {
            if let Some(a) = arg
                && !a.is_empty()
            {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!("`rattle::pure` takes no arguments, found `({a})`"),
                    span,
                });
                return None;
            }
            Some(ContractAnnotation {
                kind: ContractKind::Pure,
                span,
                raw,
            })
        }
        "requires" | "ensures" | "invariant" => {
            let Some(expr_text) = arg else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!("`rattle::{name}` requires an expression in parentheses"),
                    span,
                });
                return None;
            };
            if expr_text.is_empty() {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::VacuousContract,
                    message: format!("vacuous empty expression in `rattle::{name}()`"),
                    span,
                });
                return None;
            }
            let parsed = match parse_expr(expr_text) {
                Ok(e) => Some(e),
                Err(err) => {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ParseError,
                        message: format!("invalid expression in `rattle::{name}`: {err}"),
                        span,
                    });
                    None
                }
            };
            let kind = match name {
                "requires" => ContractKind::Requires {
                    expr_text: expr_text.to_string(),
                    expr: parsed,
                },
                "ensures" => ContractKind::Ensures {
                    expr_text: expr_text.to_string(),
                    expr: parsed,
                },
                _ => ContractKind::Invariant {
                    expr_text: expr_text.to_string(),
                    expr: parsed,
                },
            };
            Some(ContractAnnotation { kind, span, raw })
        }
        "state_enum" => {
            let Some(body) = arg else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: "`rattle::state_enum` expects `(<Name>: V1, V2, ...)`".to_string(),
                    span,
                });
                return None;
            };
            let Some((enum_name_raw, variants_raw)) = body.split_once(':') else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!(
                        "`rattle::state_enum` expects `<Name>: V1, V2, ...`, found `{body}`"
                    ),
                    span,
                });
                return None;
            };
            let enum_name = enum_name_raw.trim();
            if !is_valid_ident(enum_name) {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!("invalid enum name `{enum_name}` in `rattle::state_enum`"),
                    span,
                });
                return None;
            }
            let variants: Vec<String> = variants_raw
                .split(',')
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .map(ToString::to_string)
                .collect();
            if variants.is_empty() {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::VacuousContract,
                    message: format!(
                        "vacuous `rattle::state_enum({enum_name})` declares zero variants"
                    ),
                    span,
                });
                return None;
            }
            let mut seen = BTreeSet::new();
            for v in &variants {
                if !is_valid_ident(v) {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ParseError,
                        message: format!(
                            "invalid variant name `{v}` in `rattle::state_enum({enum_name})`"
                        ),
                        span,
                    });
                    return None;
                }
                if !seen.insert(v.clone()) {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ContractContradiction,
                        message: format!(
                            "duplicate variant `{v}` in `rattle::state_enum({enum_name})`"
                        ),
                        span,
                    });
                    return None;
                }
            }
            Some(ContractAnnotation {
                kind: ContractKind::StateEnum {
                    name: enum_name.to_string(),
                    variants,
                },
                span,
                raw,
            })
        }
        "theorem" => {
            let Some(body) = arg else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: "`rattle::theorem` expects `(<name>: <lhs> == <rhs>)`".to_string(),
                    span,
                });
                return None;
            };
            let Some((thm_name_raw, eq_body_raw)) = body.split_once(':') else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!(
                        "`rattle::theorem` expects `<name>: <lhs> == <rhs>`, found `{body}`"
                    ),
                    span,
                });
                return None;
            };
            let thm_name = thm_name_raw.trim();
            if !is_valid_ident(thm_name) {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!("invalid theorem name `{thm_name}`"),
                    span,
                });
                return None;
            }
            let (binders, eq_part) = match parse_theorem_binders(eq_body_raw) {
                Ok(v) => v,
                Err(msg) => {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ParseError,
                        message: msg,
                        span,
                    });
                    return None;
                }
            };
            let Some((lhs_text, rhs_text)) = split_top_level_eq(eq_part) else {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ParseError,
                    message: format!(
                        "`rattle::theorem({thm_name})` expects `<lhs> == <rhs>`, found `{eq_part}`"
                    ),
                    span,
                });
                return None;
            };
            let lhs = match parse_expr(lhs_text) {
                Ok(e) => Some(e),
                Err(err) => {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ParseError,
                        message: format!(
                            "invalid LHS in `rattle::theorem({thm_name})`: {err}"
                        ),
                        span,
                    });
                    None
                }
            };
            let rhs = match parse_expr(rhs_text) {
                Ok(e) => Some(e),
                Err(err) => {
                    diagnostics.push(ParserDiagnostic {
                        kind: ParserDiagnosticKind::ParseError,
                        message: format!(
                            "invalid RHS in `rattle::theorem({thm_name})`: {err}"
                        ),
                        span,
                    });
                    None
                }
            };
            Some(ContractAnnotation {
                kind: ContractKind::Theorem {
                    name: thm_name.to_string(),
                    binders,
                    lhs_text: lhs_text.to_string(),
                    rhs_text: rhs_text.to_string(),
                    lhs,
                    rhs,
                },
                span,
                raw,
            })
        }
        other => {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::ParseError,
                message: format!("unknown Rattle contract annotation `rattle::{other}`"),
                span,
            });
            None
        }
    }
}

// ============================================================================
// Function signature & body parsing from Rust token stream
// ============================================================================

fn parse_params_text(raw: &str) -> Vec<ParamSpec> {
    let mut params = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = raw.as_bytes();
    let mut parts = Vec::new();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'<' | b'{' => depth += 1,
            b')' | b']' | b'>' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                parts.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= raw.len() {
        parts.push(&raw[start..]);
    }

    for part in parts {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name_part, ty_part)) = trimmed.split_once(':') {
            let name = name_part
                .trim()
                .strip_prefix("mut ")
                .unwrap_or(name_part.trim())
                .trim()
                .to_string();
            let ty = ty_part.trim().to_string();
            if !name.is_empty() && !ty.is_empty() {
                params.push(ParamSpec { name, ty });
            }
        }
    }
    params
}

fn find_matching_delim(
    toks: &[RustTok],
    open_idx: usize,
    open_kind: &RustTokKind,
    close_kind: &RustTokKind,
) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        if &tok.kind == open_kind {
            depth += 1;
        } else if &tok.kind == close_kind {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn is_test_attribute(toks: &[RustTok], hash_idx: usize) -> Option<usize> {
    // Handles `#[test]` or `#[core::prelude::v1::test]`
    if !matches!(toks.get(hash_idx + 1).map(|t| &t.kind), Some(RustTokKind::LBracket)) {
        return None;
    }
    let close_idx = find_matching_delim(
        toks,
        hash_idx + 1,
        &RustTokKind::LBracket,
        &RustTokKind::RBracket,
    )?;
    let inner = &toks[hash_idx + 2..close_idx];
    let is_test = match inner {
        [RustTok { kind: RustTokKind::Ident(name), .. }] if name == "test" => true,
        _ => {
            inner
                .last()
                .map(|t| matches!(&t.kind, RustTokKind::Ident(s) if s == "test"))
                .unwrap_or(false)
                && inner.iter().any(|t| matches!(t.kind, RustTokKind::ColonColon))
        }
    };
    if is_test {
        Some(close_idx)
    } else {
        None
    }
}

/// Parse a Rust source string, extracting all Rattle contract annotations, functions,
/// purity violations, and spec contradictions/vacuousness diagnostics.
pub fn parse_rust_contracts(source: &str) -> ParsedModule {
    let toks = lex_rust(source, 0);
    let mut annotations = Vec::new();
    let mut state_enums = Vec::new();
    let mut theorems = Vec::new();
    let mut module_invariants = Vec::new();
    let mut functions = Vec::new();
    let mut diagnostics = Vec::new();
    let mut has_rust_tests = false;

    let mut pending_fn_annots: Vec<ContractAnnotation> = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    let mut recent_unsafe_kw: Option<Span> = None;

    while i < toks.len() {
        match &toks[i].kind {
            RustTokKind::LineComment(text) => {
                if let Some(directive) = extract_rattle_directive(text) {
                    let span = Span::from_bytes(source, toks[i].start, toks[i].end);
                    if let Some(annot) =
                        parse_directive(directive, text.clone(), span, &mut diagnostics)
                    {
                        annotations.push(annot.clone());
                        match &annot.kind {
                            ContractKind::StateEnum { name, variants } => {
                                state_enums.push(StateEnumDecl {
                                    name: name.clone(),
                                    variants: variants.clone(),
                                    span: annot.span,
                                });
                            }
                            ContractKind::Theorem {
                                name,
                                binders,
                                lhs_text,
                                rhs_text,
                                lhs,
                                rhs,
                            } => {
                                if let (Some(lhs), Some(rhs)) = (lhs.clone(), rhs.clone()) {
                                    theorems.push(TheoremDecl {
                                        name: name.clone(),
                                        binders: binders.clone(),
                                        lhs_text: lhs_text.clone(),
                                        rhs_text: rhs_text.clone(),
                                        lhs,
                                        rhs,
                                        span: annot.span,
                                    });
                                }
                            }
                            ContractKind::Pure
                            | ContractKind::Requires { .. }
                            | ContractKind::Ensures { .. }
                            | ContractKind::Invariant { .. } => {
                                pending_fn_annots.push(annot);
                            }
                        }
                    }
                }
                i += 1;
            }
            RustTokKind::AttrHash => {
                if is_test_attribute(&toks, i).is_some() {
                    has_rust_tests = true;
                }
                // Skip the attribute `[...]` so attributes between `//@ rattle::...` and `fn`
                // don't disturb pending annotations.
                if matches!(toks.get(i + 1).map(|t| &t.kind), Some(RustTokKind::LBracket))
                    && let Some(close) = find_matching_delim(
                        &toks,
                        i + 1,
                        &RustTokKind::LBracket,
                        &RustTokKind::RBracket,
                    )
                {
                    i = close + 1;
                } else {
                    i += 1;
                }
            }
            RustTokKind::LBrace => {
                brace_depth += 1;
                recent_unsafe_kw = None;
                i += 1;
            }
            RustTokKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                recent_unsafe_kw = None;
                i += 1;
            }
            RustTokKind::Ident(word) if word == "unsafe" => {
                recent_unsafe_kw = Some(Span::from_bytes(source, toks[i].start, toks[i].end));
                i += 1;
            }
            RustTokKind::Ident(word) if word == "pub" => {
                // Skip `pub` and optional `pub(crate)` modifier without clearing pending annotations
                if matches!(toks.get(i + 1).map(|t| &t.kind), Some(RustTokKind::LParen))
                    && let Some(close) = find_matching_delim(
                        &toks,
                        i + 1,
                        &RustTokKind::LParen,
                        &RustTokKind::RParen,
                    )
                {
                    i = close + 1;
                } else {
                    i += 1;
                }
            }
            RustTokKind::Ident(word) if word == "const" || word == "async" => {
                i += 1;
            }
            RustTokKind::Ident(word) if word == "fn" => {
                let fn_kw_start = toks[i].start;
                let unsafe_kw_span = recent_unsafe_kw.take();
                let is_unsafe_fn = unsafe_kw_span.is_some();

                let Some(RustTok {
                    kind: RustTokKind::Ident(fn_name),
                    ..
                }) = toks.get(i + 1)
                else {
                    i += 1;
                    continue;
                };
                let fn_name = fn_name.clone();

                // Locate parameter list `(...)`
                let mut j = i + 2;
                // Skip optional generic params `<...>`
                if matches!(
                    toks.get(j).map(|t| &t.kind),
                    Some(RustTokKind::Symbol(s)) if s == "<"
                ) {
                    let mut angle = 0usize;
                    while j < toks.len() {
                        match &toks[j].kind {
                            RustTokKind::Symbol(s) if s == "<" => angle += 1,
                            RustTokKind::Symbol(s) if s == ">" => {
                                angle = angle.saturating_sub(1);
                                if angle == 0 {
                                    j += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                }
                if !matches!(toks.get(j).map(|t| &t.kind), Some(RustTokKind::LParen)) {
                    i += 1;
                    continue;
                }
                let Some(rparen_idx) =
                    find_matching_delim(&toks, j, &RustTokKind::LParen, &RustTokKind::RParen)
                else {
                    i += 1;
                    continue;
                };
                let params_raw = &source[toks[j].end..toks[rparen_idx].start];
                let params = parse_params_text(params_raw);

                // Scan until `{` or `;` for return type
                let mut k = rparen_idx + 1;
                let mut arrow_end: Option<usize> = None;
                let mut body_lbrace: Option<usize> = None;
                while k < toks.len() {
                    match &toks[k].kind {
                        RustTokKind::Arrow if arrow_end.is_none() => {
                            arrow_end = Some(toks[k].end);
                        }
                        RustTokKind::LBrace => {
                            body_lbrace = Some(k);
                            break;
                        }
                        RustTokKind::Semi => {
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }

                let Some(lbrace_idx) = body_lbrace else {
                    // Trait method declaration without body
                    pending_fn_annots.clear();
                    i = k + 1;
                    continue;
                };
                let Some(rbrace_idx) = find_matching_delim(
                    &toks,
                    lbrace_idx,
                    &RustTokKind::LBrace,
                    &RustTokKind::RBrace,
                ) else {
                    i = lbrace_idx + 1;
                    continue;
                };

                let return_type = arrow_end.map(|a_end| {
                    let raw_ret = source[a_end..toks[lbrace_idx].start].trim();
                    raw_ret
                        .split("where")
                        .next()
                        .unwrap_or(raw_ret)
                        .trim()
                        .to_string()
                });

                let sig_span = Span::from_bytes(source, fn_kw_start, toks[lbrace_idx].start);
                let body_start = toks[lbrace_idx].start;
                let body_end = toks[rbrace_idx].end;
                let body_span = Span::from_bytes(source, body_start, body_end);
                let inner_body = source[toks[lbrace_idx].end..toks[rbrace_idx].start].to_string();

                let mut is_pure = false;
                let mut requires = Vec::new();
                let mut ensures = Vec::new();
                let mut invariants = Vec::new();
                for annot in pending_fn_annots.drain(..) {
                    match &annot.kind {
                        ContractKind::Pure => is_pure = true,
                        ContractKind::Requires { .. } => requires.push(annot),
                        ContractKind::Ensures { .. } => ensures.push(annot),
                        ContractKind::Invariant { .. } => invariants.push(annot),
                        _ => {}
                    }
                }

                // Check for `#[test]` inside nested items? Not needed for top-level,
                // but check if body has nested `#[test]` or `unsafe` tokens.
                let body_toks = &toks[lbrace_idx + 1..rbrace_idx];
                for bt_idx in 0..body_toks.len() {
                    if matches!(body_toks[bt_idx].kind, RustTokKind::AttrHash)
                        && is_test_attribute(body_toks, bt_idx).is_some()
                    {
                        has_rust_tests = true;
                    }
                }

                let func = RustFunction {
                    name: fn_name,
                    is_unsafe_fn,
                    unsafe_kw_span,
                    params,
                    return_type,
                    sig_span,
                    body_span,
                    body_source: inner_body,
                    is_pure,
                    requires,
                    ensures,
                    invariants,
                };
                functions.push(func);
                i = rbrace_idx + 1;
            }
            RustTokKind::Ident(word)
                if brace_depth == 0
                    && matches!(
                        word.as_str(),
                        "struct" | "enum" | "impl" | "trait" | "type" | "static" | "mod" | "use"
                    ) =>
            {
                recent_unsafe_kw = None;
                // Invariants placed on types/modules become module-level invariants;
                // pure/requires/ensures must attach to a function.
                for annot in pending_fn_annots.drain(..) {
                    if matches!(annot.kind, ContractKind::Invariant { .. }) {
                        module_invariants.push(annot);
                    } else {
                        diagnostics.push(ParserDiagnostic {
                            kind: ParserDiagnosticKind::ParseError,
                            message: format!(
                                "`rattle::{}` must annotate a `fn` item, found `{word}`",
                                annot.kind.kind_name()
                            ),
                            span: annot.span,
                        });
                    }
                }
                i += 1;
            }
            _ => {
                recent_unsafe_kw = None;
                i += 1;
            }
        }
    }

    // Flush any trailing pending annotations at EOF
    for annot in pending_fn_annots.drain(..) {
        if matches!(annot.kind, ContractKind::Invariant { .. }) {
            module_invariants.push(annot);
        } else {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::ParseError,
                message: format!(
                    "dangling `rattle::{}` annotation is not followed by a `fn` item",
                    annot.kind.kind_name()
                ),
                span: annot.span,
            });
        }
    }

    // Check purity violations on every `//@ rattle::pure` function
    for func in &functions {
        if func.is_pure {
            check_purity(source, func, &mut diagnostics);
        }
    }

    // Check vacuousness and contradictions on function clauses and module invariants
    for func in &functions {
        check_clause_group("requires", &func.requires, &mut diagnostics);
        check_clause_group("ensures", &func.ensures, &mut diagnostics);
        check_clause_group("invariant", &func.invariants, &mut diagnostics);
        if !func.requires.is_empty() && !func.invariants.is_empty() {
            let mut combined = func.requires.clone();
            combined.extend(func.invariants.iter().cloned());
            check_cross_clause_contradictions("requires+invariant", &combined, &mut diagnostics);
        }
    }
    check_clause_group("invariant", &module_invariants, &mut diagnostics);

    ParsedModule {
        annotations,
        state_enums,
        theorems,
        module_invariants,
        functions,
        diagnostics,
        has_rust_tests,
    }
}

fn check_purity(source: &str, func: &RustFunction, diagnostics: &mut Vec<ParserDiagnostic>) {
    if func.is_unsafe_fn {
        let span = func.unsafe_kw_span.unwrap_or(func.sig_span);
        diagnostics.push(ParserDiagnostic {
            kind: ParserDiagnosticKind::PurityViolation,
            message: format!(
                "`unsafe fn {}` violates `//@ rattle::pure` contract",
                func.name
            ),
            span,
        });
    }
    // Lex the function body using exact base offset inside `source`
    // body_span.start points at `{`, so inner body starts at `body_span.start + 1`.
    let inner_base = func.body_span.start as usize + 1;
    let body_toks = lex_rust(&func.body_source, inner_base);
    for tok in body_toks {
        if matches!(&tok.kind, RustTokKind::Ident(word) if word == "unsafe") {
            let span = Span::from_bytes(source, tok.start, tok.end);
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::PurityViolation,
                message: format!(
                    "`unsafe` block is forbidden inside `//@ rattle::pure` function `{}`",
                    func.name
                ),
                span,
            });
        }
    }
}

// ============================================================================
// Vacuousness & contradiction analysis for requires / ensures / invariant
// ============================================================================

fn extract_clause_expr(annot: &ContractAnnotation) -> Option<&Expr> {
    match &annot.kind {
        ContractKind::Requires { expr, .. }
        | ContractKind::Ensures { expr, .. }
        | ContractKind::Invariant { expr, .. } => expr.as_ref(),
        _ => None,
    }
}

fn is_const_literal(e: &Expr) -> bool {
    matches!(
        e,
        Expr::BoolLit(_) | Expr::IntLit(_) | Expr::EnumVariant { .. }
    )
}

fn is_negation_of(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Unary { op: UnaryOp::Not, expr }, other)
        | (other, Expr::Unary { op: UnaryOp::Not, expr }) => expr.as_ref() == other,
        (
            Expr::Binary { op: BinOp::Eq, lhs: l1, rhs: r1 },
            Expr::Binary { op: BinOp::Ne, lhs: l2, rhs: r2 },
        )
        | (
            Expr::Binary { op: BinOp::Ne, lhs: l1, rhs: r1 },
            Expr::Binary { op: BinOp::Eq, lhs: l2, rhs: r2 },
        ) => (l1 == l2 && r1 == r2) || (l1 == r2 && r1 == l2),
        _ => false,
    }
}

fn is_vacuous_expr(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::BoolLit(true) => Some("constant `true` is vacuous"),
        Expr::Unary { op: UnaryOp::Not, expr: inner } if matches!(inner.as_ref(), Expr::BoolLit(false)) => {
            Some("`!false` is vacuously true")
        }
        Expr::Binary { op: BinOp::Eq, lhs, rhs } if lhs == rhs => {
            Some("reflexive equality `x == x` is vacuously true")
        }
        Expr::Binary { op: BinOp::Le | BinOp::Ge, lhs, rhs } if lhs == rhs => {
            Some("reflexive bound `x <= x` / `x >= x` is vacuously true")
        }
        Expr::Binary { op: BinOp::Or, lhs, rhs } => {
            if matches!(lhs.as_ref(), Expr::BoolLit(true))
                || matches!(rhs.as_ref(), Expr::BoolLit(true))
            {
                Some("disjunction with `true` is vacuously true")
            } else if is_negation_of(lhs, rhs) {
                Some("tautology `P || !P` is vacuously true")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_self_contradictory_expr(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::BoolLit(false) => Some("constant `false` is contradictory"),
        Expr::Unary { op: UnaryOp::Not, expr: inner } if matches!(inner.as_ref(), Expr::BoolLit(true)) => {
            Some("`!true` is contradictory")
        }
        Expr::Binary { op: BinOp::Ne, lhs, rhs } if lhs == rhs => {
            Some("irreflexive inequality `x != x` is contradictory")
        }
        Expr::Binary { op: BinOp::Lt | BinOp::Gt, lhs, rhs } if lhs == rhs => {
            Some("strict self-comparison `x < x` / `x > x` is contradictory")
        }
        Expr::Binary { op: BinOp::Eq, lhs, rhs }
            if is_const_literal(lhs) && is_const_literal(rhs) && lhs != rhs =>
        {
            Some("equality between distinct constants is contradictory")
        }
        Expr::Binary { op: BinOp::And, lhs, rhs } => {
            if matches!(lhs.as_ref(), Expr::BoolLit(false))
                || matches!(rhs.as_ref(), Expr::BoolLit(false))
            {
                Some("conjunction with `false` is contradictory")
            } else if is_negation_of(lhs, rhs) {
                Some("conjunction `P && !P` is contradictory")
            } else {
                is_self_contradictory_expr(lhs).or_else(|| is_self_contradictory_expr(rhs))
            }
        }
        _ => None,
    }
}

fn collect_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Binary { op: BinOp::And, lhs, rhs } => {
            collect_conjuncts(lhs, out);
            collect_conjuncts(rhs, out);
        }
        other => out.push(other),
    }
}

fn check_clause_group(
    group_name: &str,
    clauses: &[ContractAnnotation],
    diagnostics: &mut Vec<ParserDiagnostic>,
) {
    for clause in clauses {
        let Some(expr) = extract_clause_expr(clause) else {
            continue;
        };
        if let Some(reason) = is_self_contradictory_expr(expr) {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::ContractContradiction,
                message: format!("contradictory `rattle::{group_name}` contract: {reason}"),
                span: clause.span,
            });
            continue;
        }
        if let Some(reason) = is_vacuous_expr(expr) {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::VacuousContract,
                message: format!("vacuous `rattle::{group_name}` contract: {reason}"),
                span: clause.span,
            });
        }
    }
    check_cross_clause_contradictions(group_name, clauses, diagnostics);
}

fn check_cross_clause_contradictions(
    group_name: &str,
    clauses: &[ContractAnnotation],
    diagnostics: &mut Vec<ParserDiagnostic>,
) {
    let mut atoms: Vec<(&Expr, Span)> = Vec::new();
    for clause in clauses {
        if let Some(expr) = extract_clause_expr(clause) {
            let mut sub = Vec::new();
            collect_conjuncts(expr, &mut sub);
            for atom in sub {
                atoms.push((atom, clause.span));
            }
        }
    }

    // 1. Direct negation / eq-vs-ne contradictions
    for i in 0..atoms.len() {
        for j in (i + 1)..atoms.len() {
            let (a, _) = atoms[i];
            let (b, span_b) = atoms[j];
            if is_negation_of(a, b) {
                diagnostics.push(ParserDiagnostic {
                    kind: ParserDiagnosticKind::ContractContradiction,
                    message: format!(
                        "contradictory `{group_name}` clauses: clause directly negates an earlier clause"
                    ),
                    span: span_b,
                });
                return;
            }
        }
    }

    // 2. Variable equality to distinct constants (`x == A` and `x == B`)
    let mut eq_const: BTreeMap<Expr, (Expr, Span)> = BTreeMap::new();
    for &(atom, span) in &atoms {
        if let Expr::Binary { op: BinOp::Eq, lhs, rhs } = atom {
            let pair = if is_const_literal(rhs) && !is_const_literal(lhs) {
                Some((lhs.as_ref().clone(), rhs.as_ref().clone()))
            } else if is_const_literal(lhs) && !is_const_literal(rhs) {
                Some((rhs.as_ref().clone(), lhs.as_ref().clone()))
            } else {
                None
            };
            if let Some((target, val)) = pair {
                if let Some((prev_val, _)) = eq_const.get(&target) {
                    if prev_val != &val {
                        diagnostics.push(ParserDiagnostic {
                            kind: ParserDiagnosticKind::ContractContradiction,
                            message: format!(
                                "contradictory `{group_name}` clauses: expression constrained to two distinct constant values"
                            ),
                            span,
                        });
                        return;
                    }
                } else {
                    eq_const.insert(target, (val, span));
                }
            }
        }
    }

    // 3. Integer interval bounds (`x > 5` and `x < 3`, etc.)
    let mut lower: BTreeMap<Expr, i64> = BTreeMap::new();
    let mut upper: BTreeMap<Expr, i64> = BTreeMap::new();
    for &(atom, span) in &atoms {
        let mut update = |target: &Expr, lo: Option<i64>, hi: Option<i64>| -> bool {
            if let Some(v) = lo {
                let entry = lower.entry(target.clone()).or_insert(i64::MIN);
                *entry = (*entry).max(v);
            }
            if let Some(v) = hi {
                let entry = upper.entry(target.clone()).or_insert(i64::MAX);
                *entry = (*entry).min(v);
            }
            let cur_lo = *lower.get(target).unwrap_or(&i64::MIN);
            let cur_hi = *upper.get(target).unwrap_or(&i64::MAX);
            cur_lo > cur_hi
        };

        let conflict = match atom {
            Expr::Binary { op: BinOp::Gt, lhs, rhs } => match (lhs.as_ref(), rhs.as_ref()) {
                (t, Expr::IntLit(k)) => update(t, k.checked_add(1), None),
                (Expr::IntLit(k), t) => update(t, None, k.checked_sub(1)),
                _ => false,
            },
            Expr::Binary { op: BinOp::Ge, lhs, rhs } => match (lhs.as_ref(), rhs.as_ref()) {
                (t, Expr::IntLit(k)) => update(t, Some(*k), None),
                (Expr::IntLit(k), t) => update(t, None, Some(*k)),
                _ => false,
            },
            Expr::Binary { op: BinOp::Lt, lhs, rhs } => match (lhs.as_ref(), rhs.as_ref()) {
                (t, Expr::IntLit(k)) => update(t, None, k.checked_sub(1)),
                (Expr::IntLit(k), t) => update(t, k.checked_add(1), None),
                _ => false,
            },
            Expr::Binary { op: BinOp::Le, lhs, rhs } => match (lhs.as_ref(), rhs.as_ref()) {
                (t, Expr::IntLit(k)) => update(t, None, Some(*k)),
                (Expr::IntLit(k), t) => update(t, Some(*k), None),
                _ => false,
            },
            Expr::Binary { op: BinOp::Eq, lhs, rhs } => match (lhs.as_ref(), rhs.as_ref()) {
                (t, Expr::IntLit(k)) | (Expr::IntLit(k), t) => update(t, Some(*k), Some(*k)),
                _ => false,
            },
            _ => false,
        };
        if conflict {
            diagnostics.push(ParserDiagnostic {
                kind: ParserDiagnosticKind::ContractContradiction,
                message: format!(
                    "contradictory `{group_name}` clauses: integer bounds have empty intersection"
                ),
                span,
            });
            return;
        }
    }
}
