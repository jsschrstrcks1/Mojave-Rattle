/-
  noesis-kernel-rs — Formal Proof 2: Scope Monotonicity & Private-Data Grant (IUAT 2026-11-25 Rule 2)
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace NoesisKernel.ScopeCheck

inductive Verdict where
  | allow
  | refuse

def natEq : Nat → Nat → Bool
  | 0, 0 => true
  | Nat.succ a, Nat.succ b => natEq a b
  | _, _ => false

theorem natEq_true_eq : ∀ {a b : Nat}, natEq a b = true → a = b
  | 0, 0, _ => rfl
  | Nat.succ _, Nat.succ _, h => congrArg Nat.succ (natEq_true_eq h)

theorem natEq_refl : ∀ n : Nat, natEq n n = true
  | 0 => rfl
  | Nat.succ k => natEq_refl k

def memBool (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => if natEq x y then true else memBool x ys

def InList (x : Nat) : List Nat → Prop
  | [] => False
  | y :: ys => x = y ∨ InList x ys

theorem memBool_true_iff_inList (x : Nat) : ∀ xs : List Nat, memBool x xs = true ↔ InList x xs
  | [] => ⟨fun h => Bool.noConfusion h, fun h => False.elim h⟩
  | y :: ys => by
    constructor
    · intro h
      dsimp [memBool] at h
      cases hEq : natEq x y with
      | true => exact Or.inl (natEq_true_eq hEq)
      | false =>
        rw [hEq] at h
        exact Or.inr ((memBool_true_iff_inList x ys).mp h)
    · intro h
      dsimp [memBool]
      cases h with
      | inl hxy =>
        rw [hxy, natEq_refl y]
        rfl
      | inr htail =>
        cases natEq x y with
        | true => rfl
        | false => exact (memBool_true_iff_inList x ys).mpr htail

def isSubset (parent : List Nat) : List Nat → Bool
  | [] => true
  | r :: rs => if memBool r parent then isSubset parent rs else false

theorem isSubset_true_sound (parent : List Nat) :
    ∀ req : List Nat, isSubset parent req = true → ∀ s, InList s req → InList s parent
  | [], _, _, hs => False.elim hs
  | r :: rs, hsub, s, hs => by
    dsimp [isSubset] at hsub
    cases hmem : memBool r parent with
    | false =>
      rw [hmem] at hsub
      exact Bool.noConfusion hsub
    | true =>
      rw [hmem] at hsub
      cases hs with
      | inl hsr =>
        rw [hsr]
        exact (memBool_true_iff_inList r parent).mp hmem
      | inr htail =>
        exact isSubset_true_sound parent rs hsub s htail

def checkScope (parent req : List Nat) (privateData explicitGrant : Bool) : Verdict :=
  if isSubset parent req then
    if privateData then
      if explicitGrant then Verdict.allow else Verdict.refuse
    else
      Verdict.allow
  else
    Verdict.refuse

/-- Theorem 2a: Any `ALLOW` verdict guarantees both subset monotonicity and explicit grant on private data. -/
theorem scope_check_sound (parent req : List Nat) (priv grant : Bool)
    (h : checkScope parent req priv grant = Verdict.allow) :
    (∀ s, InList s req → InList s parent) ∧ (priv = true → grant = true) := by
  dsimp [checkScope] at h
  cases hsub : isSubset parent req with
  | false =>
    rw [hsub] at h
    cases h
  | true =>
    rw [hsub] at h
    constructor
    · exact isSubset_true_sound parent req hsub
    · intro hpriv
      rw [hpriv] at h
      cases grant with
      | true => rfl
      | false => cases h

/-- Theorem 2b: Private data without an explicit current grant is ALWAYS refused. -/
theorem private_data_ungranted_refused (parent req : List Nat) :
    checkScope parent req true false = Verdict.refuse := by
  dsimp [checkScope]
  cases isSubset parent req <;> rfl

end NoesisKernel.ScopeCheck

#print axioms NoesisKernel.ScopeCheck.scope_check_sound
#print axioms NoesisKernel.ScopeCheck.private_data_ungranted_refused
