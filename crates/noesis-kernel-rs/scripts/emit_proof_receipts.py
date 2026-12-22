#!/usr/bin/env python3
"""Emit and verify the 4 standalone Lean 4.9.0-rc1 proof receipts for noesis-kernel-rs."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/Users/kenbaker/ocs-work/dialekton-training/tools")
from proof_receipt_v1 import build_proof_receipt, sha256_bytes, verify_proof_receipt

CRATE_DIR = Path("/Users/kenbaker/Mojave-Rattle/crates/noesis-kernel-rs")
PROOFS_DIR = CRATE_DIR / "proofs"
OUT_DIR = CRATE_DIR / "receipts/proofs"
LEAN_BIN = Path("/Users/kenbaker/.elan/bin/lean")

PROOFS = [
    (
        "model_admission_soundness",
        [
            "NoesisKernel.ModelAdmission.model_admission_allow_iff",
            "NoesisKernel.ModelAdmission.model_admission_top_level_mismatch",
            "NoesisKernel.ModelAdmission.model_admission_subagent_mismatch",
        ],
    ),
    (
        "scope_monotonicity",
        [
            "NoesisKernel.ScopeCheck.scope_check_sound",
            "NoesisKernel.ScopeCheck.private_data_ungranted_refused",
        ],
    ),
    (
        "claim_scope_soundness",
        [
            "NoesisKernel.ClaimScope.claim_scope_allow_iff_all_bounded",
            "NoesisKernel.ClaimScope.claim_scope_unbounded_refused",
        ],
    ),
    (
        "connector_reality_isolation",
        [
            "NoesisKernel.ConnectorReality.connector_synthetic_never_real",
            "NoesisKernel.ConnectorReality.connector_unbound_always_refused",
            "NoesisKernel.ConnectorReality.connector_allow_preserves_isolation",
        ],
    ),
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lean_ver = subprocess.check_output([str(LEAN_BIN), "--version"], text=True).strip()
    lean_sha = sha256_bytes(LEAN_BIN.resolve().read_bytes()) if LEAN_BIN.exists() else "unknown"
    rust_bin = Path("/Users/kenbaker/Mojave-Rattle/bin/noesis-kernel-rs")
    rust_sha = sha256_bytes(rust_bin.read_bytes()) if rust_bin.is_file() else "unknown"

    emitted: list[Path] = []
    for stem, theorems in PROOFS:
        src_path = PROOFS_DIR / f"{stem}.lean"
        src_code = src_path.read_text(encoding="utf-8")
        proc = subprocess.run(
            [str(LEAN_BIN), str(src_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Lean failed on {src_path}: {proc.stdout}\n{proc.stderr}")
        for thm in theorems:
            expected_line = f"'{thm}' does not depend on any axioms"
            if expected_line not in proc.stdout:
                raise RuntimeError(f"Missing zero-axiom confirmation for {thm} in:\n{proc.stdout}")

        doc = build_proof_receipt(
            proof_id=f"noesis-kernel-rs/{stem}",
            engine="lean4",
            epistemic_status="PROVEN",
            verdict="accepted",
            axioms=[],
            source_path=str(src_path),
            source_code=src_code,
            tcb_manifest={
                "checker": lean_ver,
                "lean_bin_path": str(LEAN_BIN.resolve()),
                "lean_bin_sha256": lean_sha,
                "trust_boundary": "Zero-axiom Lean 4.9.0-rc1 kernel proof; pure-std #![forbid(unsafe_code)] Rust binary tested differentially via cargo test and node --test.",
            },
            metadata={
                "theorems": theorems,
                "lean_stdout": proc.stdout.strip(),
                "rust_binary_path": str(rust_bin),
                "rust_binary_sha256": rust_sha,
            },
        )
        out_path = OUT_DIR / f"{stem}.proof-receipt.json"
        out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        emitted.append(out_path)

    for p in emitted:
        ok, msg = verify_proof_receipt(p)
        print(f"{'PASS' if ok else 'FAIL'} {p} -> {msg}")
        if not ok:
            sys.exit(1)


if __name__ == "__main__":
    main()
