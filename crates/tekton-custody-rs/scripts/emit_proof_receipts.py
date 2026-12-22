#!/usr/bin/env python3
"""Emit and verify the 3 standalone Lean 4.9.0-rc1 proof receipts for tekton-custody-rs."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/Users/kenbaker/ocs-work/dialekton-training/tools")
from proof_receipt_v1 import build_proof_receipt, sha256_bytes, verify_proof_receipt

CRATE_DIR = Path("/Users/kenbaker/Mojave-Rattle/crates/tekton-custody-rs")
PROOFS_DIR = CRATE_DIR / "proofs"
OUT_DIR = CRATE_DIR / "receipts/proofs"
LEAN_BIN = Path("/Users/kenbaker/.elan/bin/lean")

PROOFS = [
    (
        "single_custody_exclusivity",
        [
            "TektonCustody.SingleCustody.single_custody_exclusivity",
            "TektonCustody.SingleCustody.expired_lease_never_authorizes",
            "TektonCustody.SingleCustody.conflicting_active_patrons_refused",
        ],
    ),
    (
        "mailbox_generation_monotonic",
        [
            "TektonCustody.MailboxFence.mailbox_generation_monotonic",
            "TektonCustody.MailboxFence.stale_generation_always_fenced",
            "TektonCustody.MailboxFence.mismatched_consumer_always_fenced",
            "TektonCustody.MailboxFence.generation_advance_fences_prior",
        ],
    ),
    (
        "receipt_chain_append_only",
        [
            "TektonCustody.ReceiptChain.receipt_chain_append_only",
            "TektonCustody.ReceiptChain.broken_prev_link_refused",
            "TektonCustody.ReceiptChain.tampered_entry_hash_refused",
        ],
    ),
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lean_ver = subprocess.check_output([str(LEAN_BIN), "--version"], text=True).strip()
    lean_sha = sha256_bytes(LEAN_BIN.resolve().read_bytes()) if LEAN_BIN.exists() else "unknown"
    rust_bin = Path("/Users/kenbaker/Mojave-Rattle/bin/tekton-custody-rs")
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
            proof_id=f"tekton-custody-rs/{stem}",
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
