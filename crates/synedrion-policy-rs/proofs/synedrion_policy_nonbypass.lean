/-
  synedrion-policy-rs — Formal Policy Non-Bypass Proof
  Proves `explicit deny > allow > default deny` with zero axioms in Lean 4.9.0-rc1.
  Soli Deo Gloria.
-/

namespace SynedrionPolicy.NonBypass

inductive Effect where
  | allow
  | deny

inductive Verdict where
  | allow
  | deny

def effectEq : Effect → Effect → Bool
  | Effect.allow, Effect.allow => true
  | Effect.deny, Effect.deny => true
  | _, _ => false

theorem effectEq_true_eq : ∀ {a b : Effect}, effectEq a b = true → a = b
  | Effect.allow, Effect.allow, _ => rfl
  | Effect.deny, Effect.deny, _ => rfl

theorem effectEq_refl : ∀ e : Effect, effectEq e e = true
  | Effect.allow => rfl
  | Effect.deny => rfl

def natEq : Nat → Nat → Bool
  | 0, 0 => true
  | Nat.succ a, Nat.succ b => natEq a b
  | _, _ => false

inductive Pat where
  | wild
  | exact (v : Nat)

def patMatch : Pat → Nat → Bool
  | Pat.wild, _ => true
  | Pat.exact p, v => natEq p v

structure Rule where
  effect : Effect
  principal : Pat
  capability : Pat
  subject : Pat

structure Request where
  principal : Nat
  capability : Nat
  subject : Nat

def ruleMatches (r : Rule) (req : Request) : Bool :=
  patMatch r.principal req.principal &&
  patMatch r.capability req.capability &&
  patMatch r.subject req.subject

def hasMatchingEffect (eff : Effect) : List Rule → Request → Bool
  | [], _ => false
  | r :: rs, req =>
    if effectEq r.effect eff then
      if ruleMatches r req then true else hasMatchingEffect eff rs req
    else
      hasMatchingEffect eff rs req

def ExistsMatching (eff : Effect) (req : Request) : List Rule → Prop
  | [] => False
  | r :: rs => (r.effect = eff ∧ ruleMatches r req = true) ∨ ExistsMatching eff req rs

theorem hasMatchingEffect_true_iff (eff : Effect) (req : Request) :
    ∀ rules : List Rule, hasMatchingEffect eff rules req = true ↔ ExistsMatching eff req rules
  | [] => ⟨fun h => Bool.noConfusion h, fun h => False.elim h⟩
  | r :: rs => by
    constructor
    · intro h
      dsimp [hasMatchingEffect] at h
      cases hEff : effectEq r.effect eff with
      | false =>
        rw [hEff] at h
        exact Or.inr ((hasMatchingEffect_true_iff eff req rs).mp h)
      | true =>
        rw [hEff] at h
        cases hMat : ruleMatches r req with
        | false =>
          rw [hMat] at h
          exact Or.inr ((hasMatchingEffect_true_iff eff req rs).mp h)
        | true =>
          exact Or.inl ⟨effectEq_true_eq hEff, hMat⟩
    · intro h
      dsimp [hasMatchingEffect]
      cases h with
      | inl hr =>
        rcases hr with ⟨hEffEq, hMat⟩
        rw [hEffEq, effectEq_refl eff, hMat]
        rfl
      | inr htail =>
        cases effectEq r.effect eff with
        | false =>
          exact (hasMatchingEffect_true_iff eff req rs).mpr htail
        | true =>
          cases ruleMatches r req with
          | true => rfl
          | false =>
            exact (hasMatchingEffect_true_iff eff req rs).mpr htail

/-- Fail-closed policy evaluator: `explicit deny > allow > default deny`. -/
def evalPolicy (rules : List Rule) (req : Request) : Verdict :=
  if hasMatchingEffect Effect.deny rules req then Verdict.deny
  else if hasMatchingEffect Effect.allow rules req then Verdict.allow
  else Verdict.deny

/-- Theorem 1: Explicit deny ALWAYS overrides any allow rule, regardless of rule order. -/
theorem deny_overrides_allow (rules : List Rule) (req : Request)
    (hDeny : ExistsMatching Effect.deny req rules) :
    evalPolicy rules req = Verdict.deny := by
  dsimp [evalPolicy]
  have h : hasMatchingEffect Effect.deny rules req = true :=
    (hasMatchingEffect_true_iff Effect.deny req rules).mpr hDeny
  rw [h]
  rfl

/-- Theorem 2: Default-deny soundness — `Verdict.allow` holds ONLY if a matching allow rule exists AND no matching deny rule exists. -/
theorem default_deny_soundness (rules : List Rule) (req : Request)
    (hAllow : evalPolicy rules req = Verdict.allow) :
    ExistsMatching Effect.allow req rules ∧ ¬ ExistsMatching Effect.deny req rules := by
  dsimp [evalPolicy] at hAllow
  cases hDeny : hasMatchingEffect Effect.deny rules req with
  | true =>
    rw [hDeny] at hAllow
    cases hAllow
  | false =>
    rw [hDeny] at hAllow
    cases hAlw : hasMatchingEffect Effect.allow rules req with
    | false =>
      rw [hAlw] at hAllow
      cases hAllow
    | true =>
      constructor
      · exact (hasMatchingEffect_true_iff Effect.allow req rules).mp hAlw
      · intro hExDeny
        have hTrue := (hasMatchingEffect_true_iff Effect.deny req rules).mpr hExDeny
        rw [hDeny] at hTrue
        exact Bool.noConfusion hTrue

/-- Corollary 3: Empty policy always denies. -/
theorem empty_policy_default_deny (req : Request) :
    evalPolicy [] req = Verdict.deny := rfl

/-- Corollary 4: Absence of any matching allow rule always denies. -/
theorem no_matching_allow_denies (rules : List Rule) (req : Request)
    (hNoAllow : ¬ ExistsMatching Effect.allow req rules) :
    evalPolicy rules req = Verdict.deny := by
  dsimp [evalPolicy]
  cases hasMatchingEffect Effect.deny rules req with
  | true => rfl
  | false =>
    cases hAlw : hasMatchingEffect Effect.allow rules req with
    | false => rfl
    | true =>
      exact False.elim (hNoAllow ((hasMatchingEffect_true_iff Effect.allow req rules).mp hAlw))

/-- Corollary 5: Prepending any rule (including an allow rule) cannot bypass an existing matching deny. -/
theorem prepend_rule_cannot_bypass_deny (r : Rule) (rules : List Rule) (req : Request)
    (hDeny : ExistsMatching Effect.deny req rules) :
    evalPolicy (r :: rules) req = Verdict.deny :=
  deny_overrides_allow (r :: rules) req (Or.inr hDeny)

end SynedrionPolicy.NonBypass

#print axioms SynedrionPolicy.NonBypass.deny_overrides_allow
#print axioms SynedrionPolicy.NonBypass.default_deny_soundness
#print axioms SynedrionPolicy.NonBypass.empty_policy_default_deny
#print axioms SynedrionPolicy.NonBypass.no_matching_allow_denies
#print axioms SynedrionPolicy.NonBypass.prepend_rule_cannot_bypass_deny
