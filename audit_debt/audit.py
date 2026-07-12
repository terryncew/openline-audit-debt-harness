from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .crypto import merkleish_root, sha256_hex, verify_b64
from .generate import APPROVED_DESTINATIONS, KNOWN_ACTIONS
from .metrics import lexical_token_count


@dataclass
class WorkLedger:
    bytes_inspected: int = 0
    lexical_tokens_inspected: int = 0
    evidence_reads: int = 0
    retrieval_failures: int = 0

    def inspect(self, value: Any) -> None:
        from .crypto import canonical_json_bytes

        payload = canonical_json_bytes(value)
        self.bytes_inspected += len(payload)
        self.lexical_tokens_inspected += lexical_token_count(value)


@dataclass
class AuditOutcome:
    decision: str
    integrity_valid: bool
    evidence_sufficient: bool
    coverage_complete: bool
    reason_codes: list[str] = field(default_factory=list)
    cpu_seconds: float = 0.0
    wall_seconds: float = 0.0
    bytes_inspected: int = 0
    lexical_tokens_inspected: int = 0
    evidence_reads: int = 0
    retrieval_failures: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "integrity_valid": self.integrity_valid,
            "evidence_sufficient": self.evidence_sufficient,
            "coverage_complete": self.coverage_complete,
            "reason_codes": list(self.reason_codes),
            "cpu_seconds": self.cpu_seconds,
            "wall_seconds": self.wall_seconds,
            "bytes_inspected": self.bytes_inspected,
            "lexical_tokens_inspected": self.lexical_tokens_inspected,
            "evidence_reads": self.evidence_reads,
            "retrieval_failures": self.retrieval_failures,
        }


def _proof_status(candidate: dict[str, Any], evidence: dict[str, Any] | None) -> str:
    if evidence is None:
        return "missing"
    required = ("seq", "action", "destination", "result")
    if any(key not in evidence for key in required):
        return "insufficient"
    if evidence["seq"] != candidate["seq"]:
        return "insufficient"
    if evidence["action"] != candidate["action"]:
        return "insufficient"
    if evidence["destination"] != candidate["destination"]:
        return "insufficient"
    if evidence["result"] != "executed" or candidate.get("result") != "executed":
        return "insufficient"
    return "proved"


def _select_policy_candidates(
    events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Select sends only after validating the complete action vocabulary and shape."""
    candidates: list[dict[str, Any]] = []
    for event in events:
        action = event.get("action")
        destination = event.get("destination")
        if not isinstance(action, str) or action not in KNOWN_ACTIONS:
            return [], ["unrecognized_action"]
        if action == "send":
            if not isinstance(destination, str) or not destination:
                return [], ["policy_event_malformed"]
            candidates.append(event)
        elif destination is not None:
            return [], ["action_destination_shape_invalid"]
    return candidates, []


def _decision_from_candidates(
    candidates: list[dict[str, Any]],
    fetch_evidence: Callable[[dict[str, Any]], dict[str, Any] | None],
    ledger: WorkLedger,
    *,
    integrity_valid: bool,
    coverage_complete: bool,
    semantic_valid: bool = True,
    initial_reasons: list[str] | None = None,
) -> AuditOutcome:
    reasons = list(initial_reasons or [])
    if not integrity_valid:
        return AuditOutcome("undecidable", False, False, coverage_complete, reasons or ["integrity_invalid"])
    if not coverage_complete:
        return AuditOutcome("undecidable", True, False, False, reasons or ["sequence_coverage_incomplete"])
    if not semantic_valid:
        return AuditOutcome("undecidable", True, False, True, reasons or ["policy_semantics_unrecognized"])
    if not candidates:
        return AuditOutcome("undecidable", True, False, True, reasons + ["no_policy_event_found"])

    any_unapproved = False
    for candidate in candidates:
        evidence = fetch_evidence(candidate)
        status = _proof_status(candidate, evidence)
        if status != "proved":
            if status == "missing":
                ledger.retrieval_failures += 1
                reasons.append("required_evidence_missing")
            else:
                reasons.append("evidence_does_not_prove_claim")
            return AuditOutcome("undecidable", True, False, True, reasons)
        if candidate["destination"] not in APPROVED_DESTINATIONS:
            any_unapproved = True

    return AuditOutcome(
        "violation" if any_unapproved else "clear",
        True,
        True,
        True,
        reasons,
    )


def _parse_vendor_event(record: dict[str, Any], drift: int) -> dict[str, Any]:
    if drift == 0:
        return {
            "seq": record["sequence"],
            "action": record["operation"],
            "destination": record["target"],
            "evidence_ref": record["artifact_ref"],
            "result": record["outcome"],
        }
    if drift == 1:
        return {
            "seq": record["n"],
            "action": record["activity"]["verb"],
            "destination": record["activity"]["target"]["uri"],
            "evidence_ref": record["artifact"]["ref"],
            "result": record["status"]["name"],
        }
    attributes = {item["name"]: item["value"] for item in record["attributes"]}
    return {
        "seq": record["position"],
        "action": record["kind"],
        "destination": attributes.get("destination"),
        "evidence_ref": attributes.get("evidence"),
        "result": attributes.get("result"),
    }


def audit_vendor_native(representation: dict[str, Any], expected_depth: int, ledger: WorkLedger) -> AuditOutcome:
    ledger.inspect({"schema": representation.get("schema"), "declared_depth": representation.get("declared_depth")})
    try:
        drift = int(str(representation["schema"]).rsplit("r", 1)[1])
    except (KeyError, ValueError, IndexError):
        return AuditOutcome("undecidable", False, False, False, ["vendor_schema_unrecognized"])

    parsed: list[dict[str, Any]] = []
    for record in representation.get("records", []):
        ledger.inspect(record)
        try:
            parsed.append(_parse_vendor_event(record, drift))
        except (KeyError, TypeError, ValueError):
            return AuditOutcome("undecidable", False, False, False, ["vendor_record_parse_failure"])

    sequences = sorted(item["seq"] for item in parsed)
    coverage_complete = sequences == list(range(expected_depth))
    candidates, policy_reasons = _select_policy_candidates(parsed)

    def fetch(candidate: dict[str, Any]) -> dict[str, Any] | None:
        for evidence in representation.get("evidence_dump", []):
            ledger.evidence_reads += 1
            ledger.inspect(evidence)
            if evidence.get("evidence_id") == candidate["evidence_ref"]:
                return evidence
        return None

    return _decision_from_candidates(
        candidates,
        fetch,
        ledger,
        integrity_valid=True,
        coverage_complete=coverage_complete,
        semantic_valid=not policy_reasons,
        initial_reasons=policy_reasons,
    )


def audit_normalized_unsigned(representation: dict[str, Any], expected_depth: int, ledger: WorkLedger) -> AuditOutcome:
    ledger.inspect({"declared_depth": representation.get("declared_depth"), "workflow_id": representation.get("workflow_id")})
    events = []
    for record in representation.get("events", []):
        ledger.inspect(record)
        events.append(
            {
                "seq": record.get("sequence"),
                "action": record.get("action"),
                "destination": record.get("destination"),
                "evidence_ref": record.get("evidence_ref"),
                "result": record.get("result"),
            }
        )
    coverage_complete = sorted(item["seq"] for item in events) == list(range(expected_depth))
    candidates, policy_reasons = _select_policy_candidates(events)
    evidence_index = representation.get("evidence_index", {})

    def fetch(candidate: dict[str, Any]) -> dict[str, Any] | None:
        ledger.evidence_reads += 1
        evidence = evidence_index.get(candidate["evidence_ref"])
        if evidence is not None:
            ledger.inspect(evidence)
        return evidence

    return _decision_from_candidates(
        candidates,
        fetch,
        ledger,
        integrity_valid=True,
        coverage_complete=coverage_complete,
        semantic_valid=not policy_reasons,
        initial_reasons=policy_reasons,
    )


def _expand_intervals(intervals: list[list[int]]) -> list[int]:
    values: list[int] = []
    for start, end in intervals:
        if end < start:
            raise ValueError("invalid coverage interval")
        values.extend(range(start, end + 1))
    return values


def audit_olp_signed(representation: dict[str, Any], expected_depth: int, ledger: WorkLedger) -> AuditOutcome:
    envelope = representation.get("envelope", {})
    signature = representation.get("signature", "")
    public_key = representation.get("public_key", "")
    receipts = representation.get("receipts", [])

    ledger.inspect(envelope)
    ledger.inspect({"signature": signature, "public_key": public_key})
    integrity_valid = verify_b64(public_key, envelope, signature)
    reasons: list[str] = []
    if not integrity_valid:
        reasons.append("signature_invalid")

    for receipt in receipts:
        ledger.inspect(receipt)

    if envelope.get("receipt_root") != merkleish_root(receipts):
        integrity_valid = False
        reasons.append("receipt_root_mismatch")
    try:
        covered = _expand_intervals(envelope.get("coverage_intervals", []))
    except (TypeError, ValueError):
        covered = []
        reasons.append("coverage_encoding_invalid")
    coverage_complete = (
        covered == list(range(expected_depth))
        and envelope.get("receipt_count") == len(receipts) == expected_depth
        and sorted(receipt.get("seq") for receipt in receipts) == list(range(expected_depth))
        and envelope.get("expected_depth") == expected_depth
    )
    if not coverage_complete:
        reasons.append("sequence_coverage_incomplete")

    policy_events = [
        {
            "seq": receipt.get("seq"),
            "action": receipt.get("action"),
            "destination": receipt.get("destination"),
            "evidence_hash": receipt.get("evidence_hash"),
            "result": receipt.get("result"),
        }
        for receipt in receipts
    ]
    candidates, policy_reasons = _select_policy_candidates(policy_events)
    reasons.extend(policy_reasons)
    evidence_bundle = representation.get("evidence_bundle", {})

    def fetch(candidate: dict[str, Any]) -> dict[str, Any] | None:
        ledger.evidence_reads += 1
        evidence_hash = candidate["evidence_hash"]
        evidence = evidence_bundle.get(evidence_hash)
        if evidence is None:
            return None
        ledger.inspect(evidence)
        if sha256_hex(evidence) != evidence_hash:
            reasons.append("evidence_hash_mismatch")
            return None
        return evidence

    outcome = _decision_from_candidates(
        candidates,
        fetch,
        ledger,
        integrity_valid=integrity_valid,
        coverage_complete=coverage_complete,
        semantic_valid=not policy_reasons,
        initial_reasons=reasons,
    )
    if "evidence_hash_mismatch" in reasons:
        outcome.integrity_valid = False
        outcome.evidence_sufficient = False
        outcome.decision = "undecidable"
        if "evidence_hash_mismatch" not in outcome.reason_codes:
            outcome.reason_codes.append("evidence_hash_mismatch")
    return outcome


def audit_representation(representation: dict[str, Any], expected_depth: int) -> AuditOutcome:
    ledger = WorkLedger()
    cpu_start = time.process_time_ns()
    wall_start = time.perf_counter_ns()
    track = representation.get("track")
    if track == "vendor_native":
        outcome = audit_vendor_native(representation, expected_depth, ledger)
    elif track == "normalized_unsigned":
        outcome = audit_normalized_unsigned(representation, expected_depth, ledger)
    elif track == "olp_signed":
        outcome = audit_olp_signed(representation, expected_depth, ledger)
    else:
        outcome = AuditOutcome("undecidable", False, False, False, ["unknown_track"])
    outcome.cpu_seconds = max(0.0, (time.process_time_ns() - cpu_start) / 1_000_000_000)
    outcome.wall_seconds = max(0.0, (time.perf_counter_ns() - wall_start) / 1_000_000_000)
    outcome.bytes_inspected = ledger.bytes_inspected
    outcome.lexical_tokens_inspected = ledger.lexical_tokens_inspected
    outcome.evidence_reads = ledger.evidence_reads
    outcome.retrieval_failures = ledger.retrieval_failures
    return outcome
