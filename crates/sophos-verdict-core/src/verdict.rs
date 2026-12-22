//! Safe Rust runtime implementation of Sophos Verdict Algebra
//! (`Project-Sophos/sophos/src/core/verdict-algebra.mjs`).
//!
//! Strict precedence: `VOID (0) < RED (1) < UNCALIBRATED (2) < CLEAN (3)`.
//! Matches `verdictOf`, `zeroOf`, and `combine` semantics for differential parity.

use serde_json::{Number, Value as JsonValue, json};

/// Canonical Sophos verdict outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    Void,
    Red,
    Uncalibrated,
    Clean,
}

impl Verdict {
    /// Strict precedence rank: lower rank wins `combine`. VOID is contagious.
    pub const fn rank(self) -> u8 {
        match self {
            Verdict::Void => 0,
            Verdict::Red => 1,
            Verdict::Uncalibrated => 2,
            Verdict::Clean => 3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::Void => "VOID",
            Verdict::Red => "RED",
            Verdict::Uncalibrated => "UNCALIBRATED",
            Verdict::Clean => "CLEAN",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "VOID" => Some(Verdict::Void),
            "RED" => Some(Verdict::Red),
            "UNCALIBRATED" => Some(Verdict::Uncalibrated),
            "CLEAN" => Some(Verdict::Clean),
            _ => None,
        }
    }

    /// Pairwise semilattice meet: lower rank wins.
    pub const fn combine_two(self, other: Self) -> Self {
        if other.rank() < self.rank() {
            other
        } else {
            self
        }
    }
}

/// Canonical `VOID_REASONS` descriptions matching `verdict-algebra.mjs`.
pub fn void_reason_detail(code: &str) -> Option<&'static str> {
    match code {
        "INPUT_TRUNCATED" => Some("the input was truncated, so the population is unknown"),
        "IDS_MOVED" => Some("the identifiers the check keys on no longer resolve"),
        "STORE_UNREADABLE" => Some("the store could not be read"),
        "EMPTY_POPULATION" => Some("the population was empty: zero items is not zero failures"),
        "INSTRUMENT_DIED" => Some("the instrument exited without producing a result"),
        "NOT_REACHED" => Some("the check was never reached"),
        "DENOMINATOR_UNKNOWN" => {
            Some("the denominator is unknown, so a count carries no information")
        }
        _ => None,
    }
}

pub fn is_canonical_void_reason(code: &str) -> bool {
    void_reason_detail(code).is_some()
}

/// Caller-declared instrument controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Controls {
    pub positive: bool,
    pub negative: bool,
}

impl Controls {
    pub fn to_json(self) -> JsonValue {
        json!({
            "positive": self.positive,
            "negative": self.negative,
        })
    }
}

/// Structured reason attached to a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub code: String,
    pub detail: String,
    pub instrument: Option<String>,
}

impl Reason {
    pub fn simple(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            instrument: None,
        }
    }

    pub fn with_instrument(
        code: impl Into<String>,
        detail: impl Into<String>,
        instrument: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            instrument: Some(instrument.into()),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match &self.instrument {
            Some(inst) => json!({
                "code": self.code,
                "detail": self.detail,
                "instrument": inst,
            }),
            None => json!({
                "code": self.code,
                "detail": self.detail,
            }),
        }
    }
}

/// Uncertainty reported beside (or as the cause of) a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uncertainty {
    pub code: String,
    pub detail: String,
}

impl Uncertainty {
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "code": self.code,
            "detail": self.detail,
        })
    }
}

/// Input void-reason entry (either a string key or an explicit `{ code, detail }`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoidReasonInput {
    Key(String),
    Explicit {
        code: Option<String>,
        detail: Option<String>,
    },
}

/// Input to `verdict_of`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RunInput {
    pub instrument: Option<String>,
    pub denominator: Option<f64>,
    pub failures: Option<f64>,
    pub void_reasons: Vec<VoidReasonInput>,
    pub controls: Controls,
    pub blind_spot: Option<String>,
}

/// Full structured verdict output matching `verdict-algebra.mjs`.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictResult {
    pub verdict: Verdict,
    pub instrument: String,
    pub denominator: Option<f64>,
    pub failures: Option<f64>,
    pub controls: Controls,
    pub blind_spot: String,
    pub reasons: Vec<Reason>,
    pub uncertainty: Option<Uncertainty>,
    pub note: String,
}

fn f64_to_json(v: Option<f64>) -> JsonValue {
    match v {
        None => JsonValue::Null,
        Some(n) if !n.is_finite() => JsonValue::Null,
        Some(n) => {
            if n == 0.0 {
                return JsonValue::Number(Number::from(0));
            }
            if n.fract() == 0.0 && n >= (i64::MIN as f64) && n <= (i64::MAX as f64) {
                JsonValue::Number(Number::from(n as i64))
            } else {
                Number::from_f64(n)
                    .map(JsonValue::Number)
                    .unwrap_or(JsonValue::Null)
            }
        }
    }
}

fn format_js_number(n: f64) -> String {
    if n == 0.0 {
        "0".to_string()
    } else if n.fract() == 0.0 && n >= (i64::MIN as f64) && n <= (i64::MAX as f64) {
        (n as i64).to_string()
    } else {
        n.to_string()
    }
}

impl VerdictResult {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "verdict": self.verdict.as_str(),
            "instrument": self.instrument,
            "denominator": f64_to_json(self.denominator),
            "failures": f64_to_json(self.failures),
            "controls": self.controls.to_json(),
            "blindSpot": self.blind_spot,
            "reasons": self.reasons.iter().map(Reason::to_json).collect::<Vec<_>>(),
            "uncertainty": self.uncertainty.as_ref().map(Uncertainty::to_json),
            "note": self.note,
        })
    }
}

fn normalize_voids(inputs: &[VoidReasonInput], instrument: &str) -> Vec<Reason> {
    let mut out = Vec::new();
    for item in inputs {
        match item {
            VoidReasonInput::Key(s) => {
                if s.is_empty() {
                    continue;
                }
                if let Some(detail) = void_reason_detail(s) {
                    out.push(Reason::with_instrument(s.as_str(), detail, instrument));
                } else {
                    out.push(Reason::with_instrument(
                        "NOT_REACHED",
                        s.as_str(),
                        instrument,
                    ));
                }
            }
            VoidReasonInput::Explicit { code, detail } => {
                let c = code
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("NOT_REACHED");
                let d = detail
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| void_reason_detail(c))
                    .unwrap_or("");
                out.push(Reason::with_instrument(c, d, instrument));
            }
        }
    }
    out
}

/// Core verdict decision matching `verdictOf()` in `verdict-algebra.mjs`.
pub fn verdict_of(run: &RunInput) -> VerdictResult {
    let mut reasons: Vec<Reason> = Vec::new();
    let instrument = run
        .instrument
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    if instrument.is_empty() {
        reasons.push(Reason::simple(
            "NO_INSTRUMENT",
            "no instrument named; the verdict cannot be attributed or re-run",
        ));
    }

    let voids = normalize_voids(&run.void_reasons, &instrument);
    let denominator = run.denominator.filter(|n| n.is_finite());
    let controls = run.controls;
    let blind_spot = run
        .blind_spot
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    // 1. VOID first, before denominator check.
    if !voids.is_empty() {
        reasons.extend(voids);
        return VerdictResult {
            verdict: Verdict::Void,
            instrument,
            denominator,
            failures: None,
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "NOT_LOOKED",
                "a check that could not look is not a check that passed",
            )),
            note: "VOID: the finding count is withheld because it carries no information about the question asked.".to_string(),
        };
    }

    // 2. Unattributed verdict is UNCALIBRATED.
    if !reasons.is_empty() {
        return VerdictResult {
            verdict: Verdict::Uncalibrated,
            instrument,
            denominator,
            failures: run.failures,
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "UNATTRIBUTED",
                "the verdict names no instrument",
            )),
            note: "UNCALIBRATED: nothing is wrong and nothing is established.".to_string(),
        };
    }

    // 3. Negative, unknown, or zero denominator -> VOID.
    if let Some(d) = denominator
        && d < 0.0
    {
        reasons.push(Reason::simple(
            "IMPOSSIBLE_DENOMINATOR",
            format!(
                "a population of {} cannot be examined, so nothing was",
                format_js_number(d)
            ),
        ));
        return VerdictResult {
            verdict: Verdict::Void,
            instrument,
            denominator,
            failures: None,
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "NOT_LOOKED",
                "an impossible population is a check that could not look",
            )),
            note: "VOID: a negative population is arithmetic that has already failed.".to_string(),
        };
    }

    match denominator {
        None => {
            reasons.push(Reason::simple(
                "DENOMINATOR_UNKNOWN",
                "no denominator was supplied, so a count of failures says nothing about coverage",
            ));
            return VerdictResult {
                verdict: Verdict::Void,
                instrument,
                denominator: None,
                failures: None,
                controls,
                blind_spot,
                reasons,
                uncertainty: Some(Uncertainty::new(
                    "NOT_LOOKED",
                    "a count without a denominator cannot be read as a clean result",
                )),
                note: "VOID: zero of an unknown population is the shape this module exists to refuse.".to_string(),
            };
        }
        Some(d) if d == 0.0 => {
            reasons.push(Reason::simple(
                "EMPTY_POPULATION",
                "the population was empty: zero items examined is not zero failures",
            ));
            return VerdictResult {
                verdict: Verdict::Void,
                instrument,
                denominator: Some(0.0),
                failures: None,
                controls,
                blind_spot,
                reasons,
                uncertainty: Some(Uncertainty::new(
                    "NOT_LOOKED",
                    "a count without a denominator cannot be read as a clean result",
                )),
                note: "VOID: zero of an unknown population is the shape this module exists to refuse.".to_string(),
            };
        }
        Some(_) => {}
    }

    let failures = run.failures.filter(|n| n.is_finite());
    let Some(f_count) = failures else {
        reasons.push(Reason::simple(
            "NO_COUNT",
            "no failure count was supplied for a known denominator",
        ));
        return VerdictResult {
            verdict: Verdict::Uncalibrated,
            instrument,
            denominator,
            failures: None,
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "INCOMPLETE_RUN",
                "the instrument looked and reported no count",
            )),
            note: "UNCALIBRATED: the run is incomplete, which is not the same as clean.".to_string(),
        };
    };

    if f_count < 0.0 {
        reasons.push(Reason::simple(
            "IMPOSSIBLE_COUNT",
            format!("a count of {} failures cannot be observed", format_js_number(f_count)),
        ));
        return VerdictResult {
            verdict: Verdict::Uncalibrated,
            instrument,
            denominator,
            failures: Some(f_count),
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "BAD_ARITHMETIC",
                "the instrument produced an impossible count",
            )),
            note: "UNCALIBRATED: an impossible count means the instrument or its caller is wrong, not that the tree is clean.".to_string(),
        };
    }

    // 4. Findings present: RED, preserving RED even without negative control.
    if f_count > 0.0 {
        let missing = if controls.negative {
            None
        } else {
            Some(Uncertainty::new(
                "NO_NEGATIVE_CONTROL",
                "this instrument has no shown ability to stay silent, so it may also fire on lawful cases",
            ))
        };
        let note = if missing.is_some() {
            "RED: the finding stands; the instrument's false-fire rate is unmeasured and reported beside it."
        } else {
            "RED: the finding stands and the instrument has shown it can stay silent."
        };
        return VerdictResult {
            verdict: Verdict::Red,
            instrument,
            denominator,
            failures: Some(f_count),
            controls,
            blind_spot,
            reasons,
            uncertainty: missing,
            note: note.to_string(),
        };
    }

    // 5. Zero failures requires positive control.
    if !controls.positive {
        reasons.push(Reason::simple(
            "NO_POSITIVE_CONTROL",
            "nothing shows this instrument can fire, so its silence is not evidence",
        ));
        return VerdictResult {
            verdict: Verdict::Uncalibrated,
            instrument,
            denominator,
            failures: Some(0.0),
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "SILENCE_UNEARNED",
                "a gate that may never fire cannot report clean",
            )),
            note: "UNCALIBRATED: the clean result is refused because the instrument's ability to fire is unproven.".to_string(),
        };
    }

    // 6. Converse rule: blind spot must be declared.
    if blind_spot.is_empty() {
        reasons.push(Reason::simple(
            "NO_BLIND_SPOT_DECLARED",
            "a claim of coverage with no stated limit is the shape this module refuses",
        ));
        return VerdictResult {
            verdict: Verdict::Uncalibrated,
            instrument,
            denominator,
            failures: Some(0.0),
            controls,
            blind_spot: String::new(),
            reasons,
            uncertainty: Some(Uncertainty::new(
                "LIMIT_UNSTATED",
                "the instrument did not say what it cannot establish",
            )),
            note: "UNCALIBRATED: every verdict must carry the thing it cannot establish.".to_string(),
        };
    }

    // 7. CLEAN.
    VerdictResult {
        verdict: Verdict::Clean,
        instrument,
        denominator,
        failures: Some(0.0),
        controls,
        blind_spot,
        reasons,
        uncertainty: None,
        note: "CLEAN: the instrument looked, examined a known non-zero population, found nothing, and has fired before.".to_string(),
    }
}

/// Options for `combine`.
#[derive(Clone, Debug, Default)]
pub struct CombineOptions {
    pub instrument: Option<String>,
    pub blind_spot: Option<String>,
}

/// Combine a set of verdicts matching `combine()` in `verdict-algebra.mjs`.
pub fn combine(verdicts: &[VerdictResult], opts: &CombineOptions) -> VerdictResult {
    if verdicts.is_empty() {
        return verdict_of(&RunInput {
            instrument: opts.instrument.clone(),
            denominator: Some(0.0),
            failures: None,
            void_reasons: vec![VoidReasonInput::Key("EMPTY_POPULATION".to_string())],
            controls: Controls::default(),
            blind_spot: opts.blind_spot.clone(),
        });
    }

    let mut worst = &verdicts[0];
    for v in &verdicts[1..] {
        if v.verdict.rank() < worst.verdict.rank() {
            worst = v;
        }
    }

    let mut reasons = Vec::new();
    for v in verdicts {
        for r in &v.reasons {
            let inst = r
                .instrument
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&v.instrument)
                .to_string();
            reasons.push(Reason::with_instrument(&r.code, &r.detail, inst));
        }
    }

    let void_count = reasons
        .iter()
        .filter(|r| is_canonical_void_reason(&r.code))
        .count();

    let sum_caveat = "the aggregate denominator is the SUM of child denominators, so overlapping populations are counted twice";
    let child_bs = opts
        .blind_spot
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            verdicts
                .iter()
                .map(|v| v.blind_spot.as_str())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("; ")
        });
    let blind_spot = if child_bs.is_empty() {
        sum_caveat.to_string()
    } else {
        format!("{child_bs}; {sum_caveat}")
    };

    let instrument = opts
        .instrument
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            verdicts
                .iter()
                .map(|v| v.instrument.as_str())
                .collect::<Vec<_>>()
                .join("+")
        });

    let controls = Controls {
        positive: verdicts.iter().all(|v| v.controls.positive),
        negative: verdicts.iter().all(|v| v.controls.negative),
    };

    if worst.verdict == Verdict::Void {
        let red_children: Vec<&VerdictResult> = verdicts
            .iter()
            .filter(|v| v.verdict == Verdict::Red)
            .collect();
        let red_note = if !red_children.is_empty() {
            let total_red_failures: f64 = red_children
                .iter()
                .map(|v| v.failures.unwrap_or(0.0))
                .sum();
            let names = red_children
                .iter()
                .map(|v| v.instrument.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                " {} check(s) DID look and found {} finding(s): {}.",
                red_children.len(),
                format_js_number(total_red_failures),
                names
            )
        } else {
            String::new()
        };

        return VerdictResult {
            verdict: Verdict::Void,
            instrument,
            denominator: None,
            failures: None,
            controls,
            blind_spot,
            reasons,
            uncertainty: Some(Uncertainty::new(
                "NOT_LOOKED",
                "at least one check in the set could not look",
            )),
            note: format!(
                "VOID: {} of {} check(s) could not look, so the set cannot be reported clean.{}",
                void_count,
                verdicts.len(),
                red_note
            ),
        };
    }

    let total_denom: f64 = verdicts
        .iter()
        .map(|v| v.denominator.filter(|n| n.is_finite()).unwrap_or(0.0))
        .sum();
    let total_failures: f64 = verdicts
        .iter()
        .map(|v| v.failures.filter(|n| n.is_finite()).unwrap_or(0.0))
        .sum();

    VerdictResult {
        verdict: worst.verdict,
        instrument,
        denominator: Some(total_denom),
        failures: Some(total_failures),
        controls,
        blind_spot,
        reasons,
        uncertainty: worst.uncertainty.clone(),
        note: format!(
            "aggregate: the strongest claim the set supports is {}",
            worst.verdict.as_str()
        ),
    }
}

/// Parse a `RunInput` from a JSON object (matching `verdictOf(run)` JS input shape).
pub fn parse_run_input(val: &JsonValue) -> RunInput {
    let Some(obj) = val.as_object() else {
        return RunInput::default();
    };
    let instrument = obj.get("instrument").and_then(|v| match v {
        JsonValue::Null => None,
        JsonValue::String(s) if s.is_empty() => None,
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Bool(false) => None,
        other => Some(other.to_string()),
    });
    let denominator = obj.get("denominator").and_then(JsonValue::as_f64);
    let failures = obj.get("failures").and_then(JsonValue::as_f64);
    let controls = obj
        .get("controls")
        .and_then(JsonValue::as_object)
        .map(|c| Controls {
            positive: c
                .get("positive")
                .map(json_truthy)
                .unwrap_or(false),
            negative: c
                .get("negative")
                .map(json_truthy)
                .unwrap_or(false),
        })
        .unwrap_or_default();
    let blind_spot = obj
        .get("blindSpot")
        .and_then(JsonValue::as_str)
        .map(str::to_string);

    let mut void_reasons = Vec::new();
    if let Some(vr) = obj.get("voidReasons") {
        let items: Vec<&JsonValue> = match vr {
            JsonValue::Null | JsonValue::Bool(false) => vec![],
            JsonValue::Array(arr) => arr.iter().collect(),
            other => vec![other],
        };
        for item in items {
            match item {
                JsonValue::Null | JsonValue::Bool(false) => {}
                JsonValue::String(s) if !s.is_empty() => {
                    void_reasons.push(VoidReasonInput::Key(s.clone()));
                }
                JsonValue::Object(m) => {
                    let code = m
                        .get("code")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let detail = m
                        .get("detail")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    void_reasons.push(VoidReasonInput::Explicit { code, detail });
                }
                _ => {}
            }
        }
    }

    RunInput {
        instrument,
        denominator,
        failures,
        void_reasons,
        controls,
        blind_spot,
    }
}

fn json_truthy(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        JsonValue::String(s) => !s.is_empty(),
        JsonValue::Array(_) | JsonValue::Object(_) => true,
    }
}
