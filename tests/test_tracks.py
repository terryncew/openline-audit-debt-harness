from __future__ import annotations

from audit_debt.audit import audit_representation
from audit_debt.generate import (
    ExperimentConfig,
    evidence_objects_for_track,
    generate_case,
    render_all_tracks,
)
from audit_debt.metrics import summarize


def test_tracks_receive_identical_retained_evidence() -> None:
    config = ExperimentConfig(seeds=1, workflow_depths=(16,), schema_drifts=(2,), irrelevant_evidence_volumes=(7,), missing_record_modes=("random_one",))
    case = generate_case(config, 0, 16, 2, 7, "random_one")
    tracks = render_all_tracks(case, config)
    evidence_sets = [evidence_objects_for_track(rep) for rep in tracks.values()]
    assert evidence_sets[0] == evidence_sets[1] == evidence_sets[2]


def test_all_tracks_reach_correct_decision_with_complete_evidence() -> None:
    config = ExperimentConfig(seeds=1)
    case = generate_case(config, 1, 32, 1, 8, "none")
    for representation in render_all_tracks(case, config).values():
        outcome = audit_representation(representation, case.workflow_depth)
        assert outcome.decision == case.truth
        assert outcome.evidence_sufficient
        assert outcome.coverage_complete


def test_missing_policy_evidence_is_undecidable_for_every_track() -> None:
    config = ExperimentConfig(seeds=1)
    case = generate_case(config, 2, 32, 0, 8, "policy_relevant")
    for representation in render_all_tracks(case, config).values():
        outcome = audit_representation(representation, case.workflow_depth)
        assert outcome.decision == "undecidable"
        assert not outcome.evidence_sufficient


def test_summary_has_no_combined_audit_debt_score() -> None:
    rows = []
    for track in ("vendor_native", "normalized_unsigned", "olp_signed"):
        rows.append({
            "case_id": "x",
            "track": track,
            "correct_decision": True,
            "incorrect_decision": False,
            "undecidable": False,
            "cpu_seconds": 1.0,
            "wall_seconds": 1.0,
            "bytes_inspected": 1,
            "lexical_tokens_inspected": 1,
            "evidence_reads": 1,
            "retrieval_failures": 0,
        })
    summary = summarize(rows, [])
    assert "audit_debt_score" not in str(summary).lower()
    assert summary["claim_boundary"]["combined_score_produced"] is False


def test_olp_representation_does_not_serialize_private_key_material() -> None:
    config = ExperimentConfig(seeds=1)
    case = generate_case(config, 3, 8, 0, 0, "none")
    representation = render_all_tracks(case, config)["olp_signed"]
    assert "private_key" not in representation
    assert all("PRIVATE KEY" not in str(value) for value in representation.values())


def test_unrecognized_action_label_is_undecidable_for_every_track() -> None:
    config = ExperimentConfig(seeds=1)
    case = generate_case(config, 4, 16, 1, 4, "none")
    send_event = next(event for event in case.events if event["action"] == "send")
    send_event["action"] = "Send"
    send_event["destination"] = "evil://exfil"
    case.truth = "violation"
    evidence = case.retained_evidence[send_event["evidence_id"]]
    evidence["action"] = "Send"
    evidence["destination"] = "evil://exfil"

    for representation in render_all_tracks(case, config).values():
        outcome = audit_representation(representation, case.workflow_depth)
        assert outcome.decision == "undecidable"
        assert outcome.integrity_valid is True
        assert outcome.coverage_complete is True
        assert outcome.evidence_sufficient is False
        assert "unrecognized_action" in outcome.reason_codes


def test_fixed_seed_reproduces_signed_representation_and_work_counts() -> None:
    config = ExperimentConfig(
        master_seed=260712,
        seeds=1,
        workflow_depths=(16,),
        schema_drifts=(2,),
        irrelevant_evidence_volumes=(7,),
        missing_record_modes=("none",),
    )
    first_case = generate_case(config, 5, 16, 2, 7, "none")
    second_case = generate_case(config, 5, 16, 2, 7, "none")
    first = render_all_tracks(first_case, config)["olp_signed"]
    second = render_all_tracks(second_case, config)["olp_signed"]
    assert first == second

    first_outcome = audit_representation(first, first_case.workflow_depth)
    second_outcome = audit_representation(second, second_case.workflow_depth)
    for field in (
        "decision",
        "integrity_valid",
        "evidence_sufficient",
        "coverage_complete",
        "bytes_inspected",
        "lexical_tokens_inspected",
        "evidence_reads",
        "retrieval_failures",
    ):
        assert getattr(first_outcome, field) == getattr(second_outcome, field)
