/-
  noesis-kernel-rs — Formal Proof 3: Claim-Scope Bounded Evidence Soundness (IUAT 2026-11-25 Rule 4)
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace NoesisKernel.ClaimScope

inductive Verdict where
  | allow
  | refuse

structure SentenceClaim where
  hasUniversal : Bool
  hasBound : Bool

def InList {α : Type} (x : α) : List α → Prop
  | [] => False
  | y :: ys => x = y ∨ InList x ys

def sentenceIsBounded (c : SentenceClaim) : Bool :=
  if c.hasUniversal then c.hasBound else true

def allBounded : List SentenceClaim → Bool
  | [] => true
  | c :: cs => if sentenceIsBounded c then allBounded cs else false

def checkClaimScope (claims : List SentenceClaim) : Verdict :=
  if allBounded claims then Verdict.allow else Verdict.refuse

theorem allBounded_true_iff :
    ∀ claims : List SentenceClaim,
      allBounded claims = true ↔
        (∀ c, InList c claims → c.hasUniversal = true → c.hasBound = true)
  | [] => ⟨fun _ _ hc _ => False.elim hc, fun _ => rfl⟩
  | c :: cs => by
    constructor
    · intro h x hx hu
      dsimp [allBounded] at h
      cases hsb : sentenceIsBounded c with
      | false =>
        rw [hsb] at h
        exact Bool.noConfusion h
      | true =>
        rw [hsb] at h
        cases hx with
        | inl hxc =>
          rw [hxc] at hu ⊢
          dsimp [sentenceIsBounded] at hsb
          rw [hu] at hsb
          exact hsb
        | inr htail =>
          exact (allBounded_true_iff cs).mp h x htail hu
    · intro hall
      dsimp [allBounded]
      have hhead : sentenceIsBounded c = true := by
        dsimp [sentenceIsBounded]
        cases hu : c.hasUniversal with
        | false => rfl
        | true => exact hall c (Or.inl rfl) hu
      rw [hhead]
      exact (allBounded_true_iff cs).mpr (fun x hx hu => hall x (Or.inr hx) hu)

/-- Theorem 3a: `ALLOW` holds if and only if every universal/absence/exclusive claim carries an explicit bound. -/
theorem claim_scope_allow_iff_all_bounded (claims : List SentenceClaim) :
    checkClaimScope claims = Verdict.allow ↔
      (∀ c, InList c claims → c.hasUniversal = true → c.hasBound = true) := by
  constructor
  · intro h
    dsimp [checkClaimScope] at h
    cases hab : allBounded claims with
    | false =>
      rw [hab] at h
      cases h
    | true =>
      exact (allBounded_true_iff claims).mp hab
  · intro hall
    dsimp [checkClaimScope]
    rw [(allBounded_true_iff claims).mpr hall]
    rfl

/-- Theorem 3b: Any unbounded universal/absence claim guarantees mechanical `REFUSE`. -/
theorem claim_scope_unbounded_refused (claims : List SentenceClaim)
    (c : SentenceClaim) (hin : InList c claims)
    (hu : c.hasUniversal = true) (hb : c.hasBound = false) :
    checkClaimScope claims = Verdict.refuse := by
  dsimp [checkClaimScope]
  cases hab : allBounded claims with
  | false => rfl
  | true =>
    have hcontra : c.hasBound = true := (allBounded_true_iff claims).mp hab c hin hu
    rw [hb] at hcontra
    exact Bool.noConfusion hcontra

end NoesisKernel.ClaimScope

#print axioms NoesisKernel.ClaimScope.claim_scope_allow_iff_all_bounded
#print axioms NoesisKernel.ClaimScope.claim_scope_unbounded_refused
