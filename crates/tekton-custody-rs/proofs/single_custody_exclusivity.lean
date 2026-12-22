/-
  tekton-custody-rs — Formal Proof 1: Single-Custody Exclusivity & Lease Expiration
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace TektonCustody.SingleCustody

inductive Verdict where
  | allow
  | refuse

structure Lease where
  taskId : Nat
  patron : Nat
  expiresAt : Nat
  activeFlag : Bool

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

def natGt : Nat → Nat → Bool
  | 0, _ => false
  | Nat.succ _, 0 => true
  | Nat.succ a, Nat.succ b => natGt a b

def isActive (l : Lease) (now : Nat) : Bool :=
  if l.activeFlag then natGt l.expiresAt now else false

def InList (x : Lease) : List Lease → Prop
  | [] => False
  | y :: ys => x = y ∨ InList x ys

def noOtherActive (taskId patron now : Nat) : List Lease → Bool
  | [] => true
  | l :: ls =>
    if natEq l.taskId taskId then
      if isActive l now then
        if natEq l.patron patron then noOtherActive taskId patron now ls else false
      else
        noOtherActive taskId patron now ls
    else
      noOtherActive taskId patron now ls

def hasOwnActive (taskId patron now : Nat) : List Lease → Bool
  | [] => false
  | l :: ls =>
    if natEq l.taskId taskId then
      if isActive l now then
        if natEq l.patron patron then true else hasOwnActive taskId patron now ls
      else
        hasOwnActive taskId patron now ls
    else
      hasOwnActive taskId patron now ls

def checkLease (leases : List Lease) (taskId patron now : Nat) : Verdict :=
  if noOtherActive taskId patron now leases then
    if hasOwnActive taskId patron now leases then Verdict.allow else Verdict.refuse
  else
    Verdict.refuse

theorem noOtherActive_sound (taskId patron now : Nat) :
    ∀ (leases : List Lease),
      noOtherActive taskId patron now leases = true →
      ∀ l, InList l leases → l.taskId = taskId → isActive l now = true → l.patron = patron
  | [], _, _, hIn, _, _ => False.elim hIn
  | y :: ys, hNo, l, hIn, hTask, hAct => by
    dsimp [noOtherActive] at hNo
    cases hIn with
    | inl hEq =>
      rw [hEq] at hTask hAct
      rw [hTask, natEq_refl taskId, hAct] at hNo
      cases hPat : natEq y.patron patron with
      | true =>
        rw [hEq]
        exact natEq_true_eq hPat
      | false =>
        rw [hPat] at hNo
        exact Bool.noConfusion hNo
    | inr hTail =>
      cases hYt : natEq y.taskId taskId with
      | false =>
        rw [hYt] at hNo
        exact noOtherActive_sound taskId patron now ys hNo l hTail hTask hAct
      | true =>
        rw [hYt] at hNo
        cases hYa : isActive y now with
        | false =>
          rw [hYa] at hNo
          exact noOtherActive_sound taskId patron now ys hNo l hTail hTask hAct
        | true =>
          rw [hYa] at hNo
          cases hYp : natEq y.patron patron with
          | false =>
            rw [hYp] at hNo
            exact Bool.noConfusion hNo
          | true =>
            rw [hYp] at hNo
            exact noOtherActive_sound taskId patron now ys hNo l hTail hTask hAct

theorem hasOwnActive_sound (taskId patron now : Nat) :
    ∀ (leases : List Lease),
      hasOwnActive taskId patron now leases = true →
      ∃ l, InList l leases ∧ l.taskId = taskId ∧ l.patron = patron ∧ isActive l now = true
  | [], h => Bool.noConfusion h
  | y :: ys, h => by
    dsimp [hasOwnActive] at h
    cases hYt : natEq y.taskId taskId with
    | false =>
      rw [hYt] at h
      let ⟨l, hIn, hTask, hPat, hAct⟩ := hasOwnActive_sound taskId patron now ys h
      exact ⟨l, Or.inr hIn, hTask, hPat, hAct⟩
    | true =>
      rw [hYt] at h
      cases hYa : isActive y now with
      | false =>
        rw [hYa] at h
        let ⟨l, hIn, hTask, hPat, hAct⟩ := hasOwnActive_sound taskId patron now ys h
        exact ⟨l, Or.inr hIn, hTask, hPat, hAct⟩
      | true =>
        rw [hYa] at h
        cases hYp : natEq y.patron patron with
        | true =>
          exact ⟨y, Or.inl rfl, natEq_true_eq hYt, natEq_true_eq hYp, hYa⟩
        | false =>
          rw [hYp] at h
          let ⟨l, hIn, hTask, hPat, hAct⟩ := hasOwnActive_sound taskId patron now ys h
          exact ⟨l, Or.inr hIn, hTask, hPat, hAct⟩

/-- Theorem 1a: Single-Custody Exclusivity.
    If `checkLease` returns `ALLOW`, then:
    (1) `patron` holds an active (unexpired) lease for `taskId`, and
    (2) any two active leases for `taskId` in `leases` must belong to the same patron (`patron`). -/
theorem single_custody_exclusivity (leases : List Lease) (taskId patron now : Nat)
    (h : checkLease leases taskId patron now = Verdict.allow) :
    (∃ l, InList l leases ∧ l.taskId = taskId ∧ l.patron = patron ∧ isActive l now = true) ∧
    (∀ l1 l2, InList l1 leases → InList l2 leases →
      l1.taskId = taskId → l2.taskId = taskId →
      isActive l1 now = true → isActive l2 now = true →
      l1.patron = l2.patron) := by
  dsimp [checkLease] at h
  cases hNo : noOtherActive taskId patron now leases with
  | false =>
    rw [hNo] at h
    cases h
  | true =>
    rw [hNo] at h
    cases hOwn : hasOwnActive taskId patron now leases with
    | false =>
      rw [hOwn] at h
      cases h
    | true =>
      constructor
      · exact hasOwnActive_sound taskId patron now leases hOwn
      · intro l1 l2 hIn1 hIn2 hT1 hT2 hA1 hA2
        have hp1 : l1.patron = patron := noOtherActive_sound taskId patron now leases hNo l1 hIn1 hT1 hA1
        have hp2 : l2.patron = patron := noOtherActive_sound taskId patron now leases hNo l2 hIn2 hT2 hA2
        rw [hp1, hp2]

/-- Theorem 1b: An expired lease (`natGt l.expiresAt now = false`) can never authorize custody. -/
theorem expired_lease_never_authorizes (l : Lease) (taskId patron now : Nat)
    (hExp : natGt l.expiresAt now = false) :
    checkLease [l] taskId patron now = Verdict.refuse := by
  have hInact : isActive l now = false := by
    dsimp [isActive]
    cases l.activeFlag with
    | false => rfl
    | true => exact hExp
  dsimp [checkLease, noOtherActive, hasOwnActive]
  cases natEq l.taskId taskId with
  | false => rfl
  | true =>
    rw [hInact]
    rfl

/-- Theorem 1c: Two distinct active patrons on the same task always cause refusal for every patron. -/
theorem conflicting_active_patrons_refused (l1 l2 : Lease) (rest : List Lease)
    (taskId patron now : Nat)
    (hT1 : l1.taskId = taskId) (hT2 : l2.taskId = taskId)
    (hA1 : isActive l1 now = true) (hA2 : isActive l2 now = true)
    (hDiff : l1.patron ≠ l2.patron) :
    checkLease (l1 :: l2 :: rest) taskId patron now = Verdict.refuse := by
  dsimp [checkLease, noOtherActive]
  rw [hT1, natEq_refl taskId, hA1]
  cases hP1 : natEq l1.patron patron with
  | false => rfl
  | true =>
    rw [hT2, natEq_refl taskId, hA2]
    cases hP2 : natEq l2.patron patron with
    | false => rfl
    | true =>
      have e1 : l1.patron = patron := natEq_true_eq hP1
      have e2 : l2.patron = patron := natEq_true_eq hP2
      have eq12 : l1.patron = l2.patron := by rw [e1, e2]
      exact False.elim (hDiff eq12)

end TektonCustody.SingleCustody

#print axioms TektonCustody.SingleCustody.single_custody_exclusivity
#print axioms TektonCustody.SingleCustody.expired_lease_never_authorizes
#print axioms TektonCustody.SingleCustody.conflicting_active_patrons_refused
