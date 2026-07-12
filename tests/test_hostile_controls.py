from __future__ import annotations

from audit_debt.runner import run_hostile_controls
from audit_debt.generate import ExperimentConfig


def _by_name():
    return {item["control"]: item for item in run_hostile_controls(ExperimentConfig(seeds=1))}


def test_valid_signature_without_proving_evidence_is_undecidable() -> None:
    result = _by_name()["valid_signature_insufficient_evidence"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is True
    assert result["evidence_sufficient"] is False
    assert "evidence_does_not_prove_claim" in result["reason_codes"]
    assert result["control_passed"]


def test_altered_receipt_after_signing_is_rejected() -> None:
    result = _by_name()["altered_receipt_after_signing"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is False
    assert result["control_passed"]


def test_altered_evidence_after_hashing_is_rejected() -> None:
    result = _by_name()["altered_evidence_after_hashing"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is False
    assert result["control_passed"]


def test_missing_evidence_object_is_undecidable() -> None:
    result = _by_name()["missing_evidence_object"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is True
    assert result["control_passed"]


def test_complete_signatures_do_not_excuse_incomplete_coverage() -> None:
    result = _by_name()["signed_incomplete_sequence_coverage"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is True
    assert result["coverage_complete"] is False
    assert result["control_passed"]


def test_signed_case_variant_action_is_undecidable() -> None:
    result = _by_name()["signed_unrecognized_action_label"]
    assert result["decision"] == "undecidable"
    assert result["integrity_valid"] is True
    assert result["coverage_complete"] is True
    assert result["evidence_sufficient"] is False
    assert "unrecognized_action" in result["reason_codes"]
    assert result["control_passed"]
