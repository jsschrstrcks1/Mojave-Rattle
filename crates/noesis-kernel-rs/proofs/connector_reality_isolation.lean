/-
  noesis-kernel-rs — Formal Proof 4: Connector Reality Isolation (IUAT 2026-11-25 Rule 1)
  Zero-axiom Lean 4.9.0-rc1 proof. Soli Deo Gloria.
-/

namespace NoesisKernel.ConnectorReality

inductive ResourceKind where
  | synthetic
  | test
  | sandbox
  | real

inductive BoundTarget where
  | realAccount
  | sandboxFixture
  | none

inductive Verdict where
  | allow
  | refuse

def isNonReal : ResourceKind → Bool
  | ResourceKind.synthetic => true
  | ResourceKind.test => true
  | ResourceKind.sandbox => true
  | ResourceKind.real => false

def checkConnectorReality (kind : ResourceKind) (target : BoundTarget) : Verdict :=
  match target with
  | BoundTarget.none => Verdict.refuse
  | BoundTarget.realAccount =>
    if isNonReal kind then Verdict.refuse else Verdict.allow
  | BoundTarget.sandboxFixture =>
    if isNonReal kind then Verdict.allow else Verdict.refuse

/-- Theorem 4a: A synthetic, test, or sandbox resource MUST NEVER touch `realAccount`. -/
theorem connector_synthetic_never_real (kind : ResourceKind) (h : isNonReal kind = true) :
    checkConnectorReality kind BoundTarget.realAccount = Verdict.refuse := by
  dsimp [checkConnectorReality]
  rw [h]
  rfl

/-- Theorem 4b: An unbound resource (`BoundTarget.none`) is ALWAYS refused regardless of kind. -/
theorem connector_unbound_always_refused (kind : ResourceKind) :
    checkConnectorReality kind BoundTarget.none = Verdict.refuse := rfl

/-- Theorem 4c: Any `ALLOW` verdict preserves strict isolation:
    non-real resources bind only to `sandboxFixture`, real resources bind only to `realAccount`,
    and the target is never `none`. -/
theorem connector_allow_preserves_isolation (kind : ResourceKind) (target : BoundTarget)
    (h : checkConnectorReality kind target = Verdict.allow) :
    (isNonReal kind = true → target = BoundTarget.sandboxFixture) ∧
    (kind = ResourceKind.real → target = BoundTarget.realAccount) ∧
    (target ≠ BoundTarget.none) := by
  cases kind <;> cases target <;> cases h
  · exact ⟨fun _ => rfl, fun hk => ResourceKind.noConfusion hk, fun hn => BoundTarget.noConfusion hn⟩
  · exact ⟨fun _ => rfl, fun hk => ResourceKind.noConfusion hk, fun hn => BoundTarget.noConfusion hn⟩
  · exact ⟨fun _ => rfl, fun hk => ResourceKind.noConfusion hk, fun hn => BoundTarget.noConfusion hn⟩
  · exact ⟨fun hnr => Bool.noConfusion hnr, fun _ => rfl, fun hn => BoundTarget.noConfusion hn⟩

end NoesisKernel.ConnectorReality

#print axioms NoesisKernel.ConnectorReality.connector_synthetic_never_real
#print axioms NoesisKernel.ConnectorReality.connector_unbound_always_refused
#print axioms NoesisKernel.ConnectorReality.connector_allow_preserves_isolation
