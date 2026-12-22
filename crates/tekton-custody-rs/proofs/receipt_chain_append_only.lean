/-
  tekton-custody-rs — Formal Proof 3: Append-Only Hash-Chained Receipt Ledger
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace TektonCustody.ReceiptChain

structure Entry where
  seq : Nat
  prevHash : Nat
  payload : Nat
  entryHash : Nat

def natEq : Nat → Nat → Bool
  | 0, 0 => true
  | Nat.succ a, Nat.succ b => natEq a b
  | _, _ => false

theorem natEq_refl : ∀ n : Nat, natEq n n = true
  | 0 => rfl
  | Nat.succ k => natEq_refl k

def verifyFrom (hashFn : Nat → Nat → Nat → Nat) (expectedSeq expectedPrev : Nat) : List Entry → Bool
  | [] => true
  | e :: rest =>
    if natEq e.seq expectedSeq then
      if natEq e.prevHash expectedPrev then
        if natEq e.entryHash (hashFn e.seq e.prevHash e.payload) then
          verifyFrom hashFn (Nat.succ expectedSeq) e.entryHash rest
        else
          false
      else
        false
    else
      false

def ledgerHead (prev : Nat) : List Entry → Nat
  | [] => prev
  | e :: rest => ledgerHead e.entryHash rest

def listLen : List Entry → Nat
  | [] => 0
  | _ :: rest => Nat.succ (listLen rest)

def listAppend : List Entry → List Entry → List Entry
  | [], ys => ys
  | x :: xs, ys => x :: listAppend xs ys

def addNat : Nat → Nat → Nat
  | a, 0 => a
  | a, Nat.succ b => Nat.succ (addNat a b)

theorem addNat_succ_left : ∀ (a b : Nat), addNat (Nat.succ a) b = Nat.succ (addNat a b)
  | _, 0 => rfl
  | a, Nat.succ b => congrArg Nat.succ (addNat_succ_left a b)

theorem verifyFrom_append_step (hashFn : Nat → Nat → Nat → Nat) :
    ∀ (entries : List Entry) (expectedSeq expectedPrev payload : Nat),
      verifyFrom hashFn expectedSeq expectedPrev entries = true →
      let nextSeq := addNat expectedSeq (listLen entries)
      let head := ledgerHead expectedPrev entries
      let newEntry : Entry :=
        { seq := nextSeq, prevHash := head, payload := payload, entryHash := hashFn nextSeq head payload }
      verifyFrom hashFn expectedSeq expectedPrev (listAppend entries [newEntry]) = true
  | [], expectedSeq, expectedPrev, payload, _ => by
    dsimp [listLen, ledgerHead, addNat, listAppend, verifyFrom]
    rw [natEq_refl expectedSeq, natEq_refl expectedPrev, natEq_refl (hashFn expectedSeq expectedPrev payload)]
    rfl
  | e :: rest, expectedSeq, expectedPrev, payload, hValid => by
    dsimp [verifyFrom] at hValid
    cases hSeq : natEq e.seq expectedSeq with
    | false =>
      rw [hSeq] at hValid
      exact Bool.noConfusion hValid
    | true =>
      rw [hSeq] at hValid
      cases hPrev : natEq e.prevHash expectedPrev with
      | false =>
        rw [hPrev] at hValid
        exact Bool.noConfusion hValid
      | true =>
        rw [hPrev] at hValid
        cases hHash : natEq e.entryHash (hashFn e.seq e.prevHash e.payload) with
        | false =>
          rw [hHash] at hValid
          exact Bool.noConfusion hValid
        | true =>
          rw [hHash] at hValid
          dsimp [listLen, ledgerHead, listAppend, verifyFrom]
          rw [hSeq, hPrev, hHash]
          have hStep := verifyFrom_append_step hashFn rest (Nat.succ expectedSeq) e.entryHash payload hValid
          rw [addNat_succ_left expectedSeq (listLen rest)] at hStep
          exact hStep

def verifyLedger (hashFn : Nat → Nat → Nat → Nat) (genesis : Nat) (entries : List Entry) : Bool :=
  verifyFrom hashFn 1 genesis entries

def appendEntry (hashFn : Nat → Nat → Nat → Nat) (genesis : Nat) (entries : List Entry) (payload : Nat) : List Entry :=
  let nextSeq := addNat 1 (listLen entries)
  let head := ledgerHead genesis entries
  let newEntry : Entry :=
    { seq := nextSeq, prevHash := head, payload := payload, entryHash := hashFn nextSeq head payload }
  listAppend entries [newEntry]

/-- Theorem 3a: Append-Only Receipt Chain Preservation.
    Appending a properly hash-chained entry to any valid ledger preserves ledger validity. -/
theorem receipt_chain_append_only (hashFn : Nat → Nat → Nat → Nat) (genesis : Nat)
    (entries : List Entry) (payload : Nat)
    (hValid : verifyLedger hashFn genesis entries = true) :
    verifyLedger hashFn genesis (appendEntry hashFn genesis entries payload) = true := by
  exact verifyFrom_append_step hashFn entries 1 genesis payload hValid

/-- Theorem 3b: A broken `prev_sha256` link is ALWAYS detected and refused. -/
theorem broken_prev_link_refused (hashFn : Nat → Nat → Nat → Nat)
    (expectedSeq expectedPrev : Nat) (e : Entry) (rest : List Entry)
    (hBroken : natEq e.prevHash expectedPrev = false) :
    verifyFrom hashFn expectedSeq expectedPrev (e :: rest) = false := by
  dsimp [verifyFrom]
  cases natEq e.seq expectedSeq with
  | false => rfl
  | true =>
    rw [hBroken]
    rfl

/-- Theorem 3c: A tampered `entry_sha256` (or tampered payload) is ALWAYS detected and refused. -/
theorem tampered_entry_hash_refused (hashFn : Nat → Nat → Nat → Nat)
    (expectedSeq expectedPrev : Nat) (e : Entry) (rest : List Entry)
    (hTampered : natEq e.entryHash (hashFn e.seq e.prevHash e.payload) = false) :
    verifyFrom hashFn expectedSeq expectedPrev (e :: rest) = false := by
  dsimp [verifyFrom]
  cases natEq e.seq expectedSeq with
  | false => rfl
  | true =>
    cases natEq e.prevHash expectedPrev with
    | false => rfl
    | true =>
      rw [hTampered]
      rfl

end TektonCustody.ReceiptChain

#print axioms TektonCustody.ReceiptChain.receipt_chain_append_only
#print axioms TektonCustody.ReceiptChain.broken_prev_link_refused
#print axioms TektonCustody.ReceiptChain.tampered_entry_hash_refused
