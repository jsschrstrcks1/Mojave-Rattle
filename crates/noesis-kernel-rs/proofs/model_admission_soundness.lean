/-
  noesis-kernel-rs — Formal Proof 1: Model Admission Soundness (IUAT 2026-11-25 Rule 3)
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace NoesisKernel.ModelAdmission

inductive ActorKind where
  | topLevel
  | subagent

inductive Verdict where
  | allow
  | mustReadmit
  | stopAndAsk

def natEq : Nat → Nat → Bool
  | 0, 0 => true
  | Nat.succ a, Nat.succ b => natEq a b
  | _, _ => false

theorem natEq_refl : ∀ n : Nat, natEq n n = true
  | 0 => rfl
  | Nat.succ k => natEq_refl k

theorem natEq_true_eq : ∀ {a b : Nat}, natEq a b = true → a = b
  | 0, 0, _ => rfl
  | Nat.succ _, Nat.succ _, h => congrArg Nat.succ (natEq_true_eq h)

theorem natEq_false_ne : ∀ (a b : Nat), a ≠ b → natEq a b = false
  | 0, 0, h => False.elim (h rfl)
  | 0, Nat.succ _, _ => rfl
  | Nat.succ _, 0, _ => rfl
  | Nat.succ a, Nat.succ b, h =>
    natEq_false_ne a b (fun hab => h (congrArg Nat.succ hab))

/-- Kernel decision for model admission (empty/missing modeled as `none`). -/
def checkModelAdmission (admitted harness : Option Nat) (actor : ActorKind) : Verdict :=
  match admitted, harness with
  | some a, some h =>
    if natEq a h then
      Verdict.allow
    else
      match actor with
      | ActorKind.topLevel => Verdict.mustReadmit
      | ActorKind.subagent => Verdict.stopAndAsk
  | _, _ =>
    match actor with
    | ActorKind.topLevel => Verdict.mustReadmit
    | ActorKind.subagent => Verdict.stopAndAsk

/-- Theorem 1a: `ALLOW` holds if and only if both models are present and equal. -/
theorem model_admission_allow_iff (admitted harness : Option Nat) (actor : ActorKind) :
    checkModelAdmission admitted harness actor = Verdict.allow ↔
      ∃ m : Nat, admitted = some m ∧ harness = some m := by
  constructor
  · intro h
    cases admitted with
    | none =>
      cases actor <;> cases h
    | some a =>
      cases harness with
      | none =>
        cases actor <;> cases h
      | some b =>
        dsimp [checkModelAdmission] at h
        cases hEq : natEq a b with
        | true =>
          exact ⟨a, rfl, congrArg some (natEq_true_eq hEq).symm⟩
        | false =>
          rw [hEq] at h
          cases actor <;> cases h
  · intro h
    match h with
    | ⟨m, ha, hb⟩ =>
      rw [ha, hb]
      dsimp [checkModelAdmission]
      rw [natEq_refl m]
      rfl

/-- Theorem 1b: Mismatch on a top-level actor forces `MUST_READMIT`. -/
theorem model_admission_top_level_mismatch (a h : Nat) (hne : a ≠ h) :
    checkModelAdmission (some a) (some h) ActorKind.topLevel = Verdict.mustReadmit := by
  dsimp [checkModelAdmission]
  rw [natEq_false_ne a h hne]
  rfl

/-- Theorem 1c: Mismatch on a subagent actor forces `STOP_AND_ASK`. -/
theorem model_admission_subagent_mismatch (a h : Nat) (hne : a ≠ h) :
    checkModelAdmission (some a) (some h) ActorKind.subagent = Verdict.stopAndAsk := by
  dsimp [checkModelAdmission]
  rw [natEq_false_ne a h hne]
  rfl

end NoesisKernel.ModelAdmission

#print axioms NoesisKernel.ModelAdmission.model_admission_allow_iff
#print axioms NoesisKernel.ModelAdmission.model_admission_top_level_mismatch
#print axioms NoesisKernel.ModelAdmission.model_admission_subagent_mismatch
