from __future__ import annotations

import csv
import json
from pathlib import Path

from audit_debt.generate import ExperimentConfig
from audit_debt.runner import run_experiment, verify_outputs


def test_runner_writes_required_outputs_and_matched_triplets(tmp_path: Path) -> None:
    config = ExperimentConfig(
        seeds=2,
        workflow_depths=(8,),
        schema_drifts=(0, 2),
        irrelevant_evidence_volumes=(0, 4),
        missing_record_modes=("none", "policy_relevant"),
    )
    run_experiment(config, tmp_path)
    for name in ("observations.csv", "summary.json", "run_manifest.json", "hostile_controls.json", "artifact_hashes.json"):
        assert (tmp_path / name).is_file()
    with (tmp_path / "observations.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    by_case = {}
    for row in rows:
        by_case.setdefault(row["case_id"], []).append(row)
    assert all(len(items) == 3 for items in by_case.values())
    assert all(len({item["evidence_availability_fingerprint"] for item in items}) == 1 for items in by_case.values())
    assert verify_outputs(tmp_path)["valid"]


def test_verifier_detects_summary_tampering(tmp_path: Path) -> None:
    config = ExperimentConfig(seeds=1, workflow_depths=(8,), schema_drifts=(0,), irrelevant_evidence_volumes=(0,), missing_record_modes=("none",))
    run_experiment(config, tmp_path)
    summary_path = tmp_path / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["claim_tests"]["bytes_reduction_vs_normalized"]["passed"] = not summary["claim_tests"]["bytes_reduction_vs_normalized"]["passed"]
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result = verify_outputs(tmp_path)
    assert not result["valid"]
    assert "artifact_hash_mismatch:summary.json" in result["errors"]
    assert "summary_semantic_recompute_mismatch" in result["errors"]


def test_verifier_detects_resealed_summary_tampering(tmp_path: Path) -> None:
    from audit_debt.crypto import sha256_hex

    config = ExperimentConfig(seeds=1, workflow_depths=(8,), schema_drifts=(0,), irrelevant_evidence_volumes=(0,), missing_record_modes=("none",))
    run_experiment(config, tmp_path)
    summary_path = tmp_path / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["claim_tests"]["bytes_reduction_vs_normalized"]["passed"] = not summary["claim_tests"]["bytes_reduction_vs_normalized"]["passed"]
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    hashes_path = tmp_path / "artifact_hashes.json"
    hashes = json.loads(hashes_path.read_text(encoding="utf-8"))
    hashes["summary.json"] = sha256_hex(summary_path.read_bytes())
    hashes_path.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result = verify_outputs(tmp_path)
    assert not result["valid"]
    assert "artifact_hash_mismatch:summary.json" not in result["errors"]
    assert "summary_semantic_recompute_mismatch" in result["errors"]


def test_verifier_detects_resealed_observation_tampering(tmp_path: Path) -> None:
    from audit_debt.crypto import sha256_hex

    config = ExperimentConfig(seeds=1, workflow_depths=(8,), schema_drifts=(0,), irrelevant_evidence_volumes=(0,), missing_record_modes=("none",))
    run_experiment(config, tmp_path)
    observations_path = tmp_path / "observations.csv"
    with observations_path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    rows[0]["decision"] = "undecidable"
    rows[0]["correct_decision"] = "False"
    rows[0]["incorrect_decision"] = "False"
    rows[0]["undecidable"] = "True"
    with observations_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    hashes_path = tmp_path / "artifact_hashes.json"
    hashes = json.loads(hashes_path.read_text(encoding="utf-8"))
    hashes["observations.csv"] = sha256_hex(observations_path.read_bytes())
    hashes_path.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result = verify_outputs(tmp_path)
    assert not result["valid"]
    assert "artifact_hash_mismatch:observations.csv" not in result["errors"]
    assert "summary_semantic_recompute_mismatch" in result["errors"]
