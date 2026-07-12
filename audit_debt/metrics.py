from __future__ import annotations

import csv
import json
import re
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from .crypto import canonical_json_bytes, sha256_hex

TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
WORK_METRICS = (
    "cpu_seconds",
    "wall_seconds",
    "bytes_inspected",
    "lexical_tokens_inspected",
    "evidence_reads",
    "retrieval_failures",
)


def lexical_token_count(value: Any) -> int:
    text = canonical_json_bytes(value).decode("utf-8")
    return len(TOKEN_RE.findall(text))


def mean(values: Iterable[float]) -> float:
    values = list(values)
    return statistics.fmean(values) if values else 0.0


def median(values: Iterable[float]) -> float:
    values = list(values)
    return statistics.median(values) if values else 0.0


def _aggregate_track(rows: list[dict[str, Any]]) -> dict[str, Any]:
    decisive = [row for row in rows if not row["undecidable"]]
    output: dict[str, Any] = {
        "observations": len(rows),
        "correct_decisions": sum(int(row["correct_decision"]) for row in rows),
        "incorrect_decisions": sum(int(row["incorrect_decision"]) for row in rows),
        "undecidable_cases": sum(int(row["undecidable"]) for row in rows),
        "correct_rate_all_cases": mean(float(row["correct_decision"]) for row in rows),
        "decisive_accuracy": mean(float(row["correct_decision"]) for row in decisive) if decisive else None,
    }
    for metric in WORK_METRICS:
        values = [float(row[metric]) for row in rows]
        output[f"mean_{metric}"] = mean(values)
        output[f"median_{metric}"] = median(values)
        output[f"total_{metric}"] = sum(values)
    return output


def summarize(rows: list[dict[str, Any]], hostile_results: list[dict[str, Any]]) -> dict[str, Any]:
    by_track: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_case: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for row in rows:
        by_track[row["track"]].append(row)
        by_case[row["case_id"]][row["track"]] = row

    paired: dict[str, Any] = {}
    for baseline in ("vendor_native", "normalized_unsigned"):
        label = f"olp_signed_minus_{baseline}"
        comparisons = []
        for case_id, tracks in sorted(by_case.items()):
            if "olp_signed" not in tracks or baseline not in tracks:
                continue
            olp = tracks["olp_signed"]
            base = tracks[baseline]
            item = {
                "case_id": case_id,
                "correct_decision_difference": int(olp["correct_decision"]) - int(base["correct_decision"]),
                "incorrect_decision_difference": int(olp["incorrect_decision"]) - int(base["incorrect_decision"]),
                "undecidable_difference": int(olp["undecidable"]) - int(base["undecidable"]),
            }
            for metric in WORK_METRICS:
                item[f"{metric}_difference"] = float(olp[metric]) - float(base[metric])
            comparisons.append(item)
        paired[label] = {
            "pairs": len(comparisons),
            "mean_correct_decision_difference": mean(x["correct_decision_difference"] for x in comparisons),
            "mean_incorrect_decision_difference": mean(x["incorrect_decision_difference"] for x in comparisons),
            "mean_undecidable_difference": mean(x["undecidable_difference"] for x in comparisons),
        }
        for metric in WORK_METRICS:
            values = [x[f"{metric}_difference"] for x in comparisons]
            paired[label][f"mean_{metric}_difference"] = mean(values)
            paired[label][f"median_{metric}_difference"] = median(values)
            relative_reductions = []
            for case_id, tracks in sorted(by_case.items()):
                if "olp_signed" not in tracks or baseline not in tracks:
                    continue
                base_value = float(tracks[baseline][metric])
                olp_value = float(tracks["olp_signed"][metric])
                if base_value > 0:
                    relative_reductions.append((base_value - olp_value) / base_value)
            paired[label][f"mean_{metric}_relative_reduction"] = mean(relative_reductions)
            paired[label][f"median_{metric}_relative_reduction"] = median(relative_reductions)

    normalized = paired.get("olp_signed_minus_normalized_unsigned", {})
    materiality_floor = 0.10
    claim_tests = {
        "decision_noninferiority_vs_normalized": {
            "passed": normalized.get("mean_correct_decision_difference", -1) >= 0
            and normalized.get("mean_incorrect_decision_difference", 1) <= 0,
            "criterion": "OLP has no fewer correct decisions and no more incorrect decisions than normalized unsigned export.",
        },
        "bytes_reduction_vs_normalized": {
            "passed": normalized.get("median_bytes_inspected_relative_reduction", 0) >= materiality_floor,
            "criterion": "Median paired inspected-byte reduction is at least 10% for OLP.",
            "median_relative_reduction": normalized.get("median_bytes_inspected_relative_reduction"),
            "materiality_floor": materiality_floor,
        },
        "tokens_reduction_vs_normalized": {
            "passed": normalized.get("median_lexical_tokens_inspected_relative_reduction", 0) >= materiality_floor,
            "criterion": "Median paired lexical-token reduction is at least 10% for OLP.",
            "median_relative_reduction": normalized.get("median_lexical_tokens_inspected_relative_reduction"),
            "materiality_floor": materiality_floor,
        },
        "evidence_read_reduction_vs_normalized": {
            "passed": normalized.get("median_evidence_reads_relative_reduction", 0) >= materiality_floor,
            "criterion": "Median paired evidence-object read reduction is at least 10% for OLP.",
            "median_relative_reduction": normalized.get("median_evidence_reads_relative_reduction"),
            "materiality_floor": materiality_floor,
        },
    }

    hostile_summary = {
        "cases": len(hostile_results),
        "all_returned_undecidable": all(row["decision"] == "undecidable" for row in hostile_results),
        "all_expected_controls_passed": all(row["control_passed"] for row in hostile_results),
        "results": hostile_results,
    }

    return {
        "schema": "openline-audit-debt-summary/0.1",
        "track_results": {track: _aggregate_track(track_rows) for track, track_rows in sorted(by_track.items())},
        "paired_differences": paired,
        "claim_tests": claim_tests,
        "declared_materiality": {
            "paired_work_reduction_floor": materiality_floor,
            "status": "frozen in v0.1.0 for future replication; current release run is exploratory",
        },
        "hostile_controls": hostile_summary,
        "claim_boundary": {
            "signature": "origin and integrity only",
            "evidence": "must independently prove the policy-relevant claim",
            "completeness": "tested separately from signature validity",
            "combined_score_produced": False,
        },
    }


def write_observations(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        raise ValueError("cannot write empty observations")
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def read_observations(path: Path) -> list[dict[str, Any]]:
    bool_fields = {
        "correct_decision",
        "incorrect_decision",
        "undecidable",
        "integrity_valid",
        "evidence_sufficient",
        "coverage_complete",
    }
    int_fields = {
        "seed_index",
        "workflow_depth",
        "schema_drift",
        "irrelevant_evidence_volume",
        "bytes_inspected",
        "lexical_tokens_inspected",
        "evidence_reads",
        "retrieval_failures",
    }
    float_fields = {"cpu_seconds", "wall_seconds"}
    rows: list[dict[str, Any]] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for raw in csv.DictReader(handle):
            row: dict[str, Any] = dict(raw)
            for field in bool_fields:
                row[field] = row[field].lower() == "true"
            for field in int_fields:
                row[field] = int(row[field])
            for field in float_fields:
                row[field] = float(row[field])
            rows.append(row)
    return rows


def json_hash(path: Path) -> str:
    return sha256_hex(json.loads(path.read_text(encoding="utf-8")))
