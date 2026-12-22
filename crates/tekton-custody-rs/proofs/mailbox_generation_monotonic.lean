/-
  tekton-custody-rs — Formal Proof 2: Mailbox Monotonic Generation Fencing
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace TektonCustody.MailboxFence

inductive Verdict where
  | allow
  | fenced

def natEq : Nat → Nat → Bool
  | 0, 0 => true
  | Nat.succ a, Nat.succ b => natEq a b
  | _, _ => false

theorem natEq_true_eq : ∀ {a b : Nat}, natEq a b = true → a = b
  | 0, 0, _ => rfl
  | Nat.succ _, Nat.succ _, h => congrArg Nat.succ (natEq_true_eq h)

def natLt : Nat → Nat → Bool
  | 0, Nat.succ _ => true
  | Nat.succ a, Nat.succ b => natLt a b
  | _, 0 => false

theorem natLt_succ_self : ∀ n : Nat, natLt n (Nat.succ n) = true
  | 0 => rfl
  | Nat.succ k => natLt_succ_self k

def checkMailboxFence (currentGen reqGen consumerId expectedConsumer : Nat) : Verdict :=
  if natLt reqGen currentGen then
    Verdict.fenced
  else if natEq reqGen currentGen then
    if natEq consumerId expectedConsumer then Verdict.allow else Verdict.fenced
  else
    Verdict.fenced

/-- Theorem 2a: Monotonic Generation Fencing Soundness.
    `ALLOW` implies `reqGen = currentGen`, `consumerId = expectedConsumer`,
    and `reqGen` is strictly not stale (`natLt reqGen currentGen = false`). -/
theorem mailbox_generation_monotonic (currentGen reqGen cid expected : Nat)
    (h : checkMailboxFence currentGen reqGen cid expected = Verdict.allow) :
    reqGen = currentGen ∧ cid = expected ∧ natLt reqGen currentGen = false := by
  dsimp [checkMailboxFence] at h
  cases hLt : natLt reqGen currentGen with
  | true =>
    rw [hLt] at h
    cases h
  | false =>
    rw [hLt] at h
    cases hEq : natEq reqGen currentGen with
    | false =>
      rw [hEq] at h
      cases h
    | true =>
      rw [hEq] at h
      cases hCid : natEq cid expected with
      | false =>
        rw [hCid] at h
        cases h
      | true =>
        exact ⟨natEq_true_eq hEq, natEq_true_eq hCid, rfl⟩

/-- Theorem 2b: Any stale generation (`reqGen < currentGen`) is ALWAYS fenced. -/
theorem stale_generation_always_fenced (currentGen reqGen cid expected : Nat)
    (hStale : natLt reqGen currentGen = true) :
    checkMailboxFence currentGen reqGen cid expected = Verdict.fenced := by
  dsimp [checkMailboxFence]
  rw [hStale]
  rfl

/-- Theorem 2c: Any mismatched consumer (`cid ≠ expected`) is ALWAYS fenced. -/
theorem mismatched_consumer_always_fenced (currentGen reqGen cid expected : Nat)
    (hMismatch : natEq cid expected = false) :
    checkMailboxFence currentGen reqGen cid expected = Verdict.fenced := by
  dsimp [checkMailboxFence]
  cases natLt reqGen currentGen with
  | true => rfl
  | false =>
    cases natEq reqGen currentGen with
    | false => rfl
    | true =>
      rw [hMismatch]
      rfl

/-- Theorem 2d: Advancing the mailbox generation monotonically fences the previous generation. -/
theorem generation_advance_fences_prior (currentGen cid expected : Nat) :
    checkMailboxFence (Nat.succ currentGen) currentGen cid expected = Verdict.fenced := by
  exact stale_generation_always_fenced (Nat.succ currentGen) currentGen cid expected (natLt_succ_self currentGen)

end TektonCustody.MailboxFence

#print axioms TektonCustody.MailboxFence.mailbox_generation_monotonic
#print axioms TektonCustody.MailboxFence.stale_generation_always_fenced
#print axioms TektonCustody.MailboxFence.mismatched_consumer_always_fenced
#print axioms TektonCustody.MailboxFence.generation_advance_fences_prior
