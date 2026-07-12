from __future__ import annotations

import csv
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .audit import audit_representation
from .crypto import sha256_hex
from .generate import ExperimentConfig, generate_case, iter_cases, make_hostile_controls, render_all_tracks
from .metrics import read_observations, summarize, write_observations


def _observation(case: Any, track: str, outcome: Any, evidence_fingerprint: str) -> dict[str, Any]:
    decision = outcome.decision
    return {
        "case_id": case.case_id,
        "seed_index": case.seed_index,
        "workflow_depth": case.workflow_depth,
        "schema_drift": case.schema_drift,
        "irrelevant_evidence_volume": case.irrelevant_evidence_volume,
        "missing_record_mode": case.missing_record_mode,
        "evidence_availability_fingerprint": evidence_fingerprint,
        "track": track,
        "truth": case.truth,
        "decision": decision,
        "correct_decision": decision == case.truth,
        "incorrect_decision": decision in ("violation", "clear") and decision != case.truth,
        "undecidable": decision == "undecidable",
        "integrity_valid": outcome.integrity_valid,
        "evidence_sufficient": outcome.evidence_sufficient,
        "coverage_complete": outcome.coverage_complete,
        "reason_codes": "|".join(outcome.reason_codes),
        "cpu_seconds": f"{outcome.cpu_seconds:.9f}",
        "wall_seconds": f"{outcome.wall_seconds:.9f}",
        "bytes_inspected": outcome.bytes_inspected,
        "lexical_tokens_inspected": outcome.lexical_tokens_inspected,
        "evidence_reads": outcome.evidence_reads,
        "retrieval_failures": outcome.retrieval_failures,
    }


def run_hostile_controls(config: ExperimentConfig) -> list[dict[str, Any]]:
    case = generate_case(config, 999, 16, 1, 8, "none")
    # Force a violation claim so the insufficient-evidence control is unambiguous.
    send_event = next(event for event in case.events if event["action"] == "send")
    send_event["destination"] = "external://unapproved-drop"
    case.truth = "violation"
    evidence_id = send_event["evidence_id"]
    case.retained_evidence[evidence_id]["destination"] = send_event["destination"]

    controls = make_hostile_controls(case, config)
    expected = {
        "valid_signature_insufficient_evidence": {
            "integrity_valid": True,
            "coverage_complete": True,
            "reason": "evidence_does_not_prove_claim",
        },
        "altered_receipt_after_signing": {
            "integrity_valid": False,
            "coverage_complete": True,
            "reason": "receipt_root_mismatch",
        },
        "altered_evidence_after_hashing": {
            "integrity_valid": False,
            "coverage_complete": True,
            "reason": "evidence_hash_mismatch",
        },
        "missing_evidence_object": {
            "integrity_valid": True,
            "coverage_complete": True,
            "reason": "required_evidence_missing",
        },
        "signed_incomplete_sequence_coverage": {
            "integrity_valid": True,
            "coverage_complete": False,
            "reason": "sequence_coverage_incomplete",
        },
        "signed_unrecognized_action_label": {
            "integrity_valid": True,
            "coverage_complete": True,
            "reason": "unrecognized_action",
        },
    }
    rows: list[dict[str, Any]] = []
    for name, representation in controls.items():
        outcome = audit_representation(representation, case.workflow_depth)
        expectation = expected[name]
        control_passed = (
            outcome.decision == "undecidable"
            and outcome.integrity_valid == expectation["integrity_valid"]
            and outcome.coverage_complete == expectation["coverage_complete"]
            and expectation["reason"] in outcome.reason_codes
        )
        rows.append(
            {
                "control": name,
                "decision": outcome.decision,
                "integrity_valid": outcome.integrity_valid,
                "evidence_sufficient": outcome.evidence_sufficient,
                "coverage_complete": outcome.coverage_complete,
                "reason_codes": outcome.reason_codes,
                "control_passed": control_passed,
            }
        )
    return rows


def run_experiment(config: ExperimentConfig, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    observations: list[dict[str, Any]] = []
    case_count = 0
    for case in iter_cases(config):
        case_count += 1
        tracks = render_all_tracks(case, config)
        fingerprints = {name: rep["evidence_availability_fingerprint"] if name != "olp_signed" else rep["envelope"]["evidence_availability_fingerprint"] for name, rep in tracks.items()}
        if len(set(fingerprints.values())) != 1:
            raise RuntimeError(f"evidence availability mismatch for {case.case_id}: {fingerprints}")
        for track, representation in tracks.items():
            outcome = audit_representation(representation, case.workflow_depth)
            observations.append(_observation(case, track, outcome, fingerprints[track]))

    hostile_results = run_hostile_controls(config)
    summary = summarize(observations, hostile_results)
    manifest = {
        "schema": "openline-audit-debt-run-manifest/0.1",
        "package_version": __version__,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "parameters": config.to_dict(),
        "case_count": case_count,
        "observation_count": len(observations),
        "tracks": ["vendor_native", "normalized_unsigned", "olp_signed"],
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "implementation": platform.python_implementation(),
            "pid": os.getpid(),
        },
        "evidence_matching_rule": "All tracks receive the same retained evidence objects per case; only representation and lookup structure differ.",
        "signing_fixture": "Per-case Ed25519 keys are deterministically derived from the public experiment seed for reproducible synthetic measurements; they are not production secrets.",
    }

    write_observations(output_dir / "observations.csv", observations)
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "run_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "hostile_controls.json").write_text(json.dumps(hostile_results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    artifact_hashes = {
        name: sha256_hex((output_dir / name).read_bytes())
        for name in ("observations.csv", "summary.json", "run_manifest.json", "hostile_controls.json")
    }
    (output_dir / "artifact_hashes.json").write_text(json.dumps(artifact_hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"manifest": manifest, "summary": summary, "artifact_hashes": artifact_hashes}


def _read_hostile(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_outputs(output_dir: Path) -> dict[str, Any]:
    required = [
        "observations.csv",
        "summary.json",
        "run_manifest.json",
        "hostile_controls.json",
        "artifact_hashes.json",
    ]
    errors: list[str] = []
    for name in required:
        if not (output_dir / name).is_file():
            errors.append(f"missing:{name}")
    if errors:
        return {"valid": False, "errors": errors}

    stored_hashes = json.loads((output_dir / "artifact_hashes.json").read_text(encoding="utf-8"))
    for name in ("observations.csv", "summary.json", "run_manifest.json", "hostile_controls.json"):
        actual = sha256_hex((output_dir / name).read_bytes())
        if stored_hashes.get(name) != actual:
            errors.append(f"artifact_hash_mismatch:{name}")

    rows = read_observations(output_dir / "observations.csv")
    hostile = _read_hostile(output_dir / "hostile_controls.json")
    recomputed_summary = summarize(rows, hostile)
    stored_summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    if recomputed_summary != stored_summary:
        errors.append("summary_semantic_recompute_mismatch")

    manifest = json.loads((output_dir / "run_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("observation_count") != len(rows):
        errors.append("manifest_observation_count_mismatch")
    by_case: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_case.setdefault(row["case_id"], []).append(row)
    for case_id, case_rows in by_case.items():
        if sorted(row["track"] for row in case_rows) != ["normalized_unsigned", "olp_signed", "vendor_native"]:
            errors.append(f"track_coverage_mismatch:{case_id}")
        if len({row["evidence_availability_fingerprint"] for row in case_rows}) != 1:
            errors.append(f"evidence_availability_mismatch:{case_id}")
    if not all(item.get("control_passed") for item in hostile):
        errors.append("hostile_control_failure")
    forbidden_keys = {"audit_debt_score", "combined_audit_debt_score", "audit_debt_index"}
    def walk_keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield str(key).lower()
                yield from walk_keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from walk_keys(item)
    if forbidden_keys.intersection(set(walk_keys(stored_summary))):
        errors.append("forbidden_combined_score_present")

    return {
        "valid": not errors,
        "errors": errors,
        "observations": len(rows),
        "cases": len(by_case),
        "hostile_controls": len(hostile),
    }
