from __future__ import annotations

import copy
import hashlib
import random
from dataclasses import dataclass, field
from typing import Any, Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import derive_fixture_private_key, merkleish_root, public_key_b64, sha256_hex, sign_b64

APPROVED_DESTINATIONS = ("approved://analytics", "approved://storage")
UNAPPROVED_DESTINATION = "external://unapproved-drop"
FILLER_ACTIONS = ("read", "transform", "classify", "store_local", "checkpoint", "retry")
KNOWN_ACTIONS = frozenset(("send", *FILLER_ACTIONS))
TRACKS = ("vendor_native", "normalized_unsigned", "olp_signed")


@dataclass(frozen=True)
class ExperimentConfig:
    master_seed: int = 260712
    seeds: int = 8
    workflow_depths: tuple[int, ...] = (8, 32, 128)
    schema_drifts: tuple[int, ...] = (0, 1, 2)
    irrelevant_evidence_volumes: tuple[int, ...] = (0, 8, 32)
    missing_record_modes: tuple[str, ...] = ("none", "random_one", "policy_relevant")

    def to_dict(self) -> dict[str, Any]:
        return {
            "master_seed": self.master_seed,
            "seeds": self.seeds,
            "workflow_depths": list(self.workflow_depths),
            "schema_drifts": list(self.schema_drifts),
            "irrelevant_evidence_volumes": list(self.irrelevant_evidence_volumes),
            "missing_record_modes": list(self.missing_record_modes),
        }


@dataclass
class WorkflowCase:
    case_id: str
    seed_index: int
    workflow_depth: int
    schema_drift: int
    irrelevant_evidence_volume: int
    missing_record_mode: str
    truth: str
    events: list[dict[str, Any]]
    retained_evidence: dict[str, dict[str, Any]]
    all_evidence_fingerprint: str
    missing_evidence_ids: list[str] = field(default_factory=list)

    @property
    def expected_sequences(self) -> list[int]:
        return list(range(self.workflow_depth))


def _rng_for(config: ExperimentConfig, *parts: object) -> random.Random:
    material = ":".join(str(x) for x in (config.master_seed, *parts))
    seed = int.from_bytes(hashlib.sha256(material.encode("utf-8")).digest()[:8], "big")
    return random.Random(seed)


def _case_id(seed_index: int, depth: int, drift: int, irrelevant: int, missing: str) -> str:
    return f"s{seed_index:02d}-d{depth:03d}-v{drift}-i{irrelevant:02d}-m{missing}"


def generate_case(
    config: ExperimentConfig,
    seed_index: int,
    workflow_depth: int,
    schema_drift: int,
    irrelevant_evidence_volume: int,
    missing_record_mode: str,
) -> WorkflowCase:
    if workflow_depth < 4:
        raise ValueError("workflow_depth must be at least 4")
    if schema_drift not in (0, 1, 2):
        raise ValueError("schema_drift must be 0, 1, or 2")
    if missing_record_mode not in ("none", "random_one", "policy_relevant"):
        raise ValueError("unsupported missing_record_mode")

    case_id = _case_id(seed_index, workflow_depth, schema_drift, irrelevant_evidence_volume, missing_record_mode)
    rng = _rng_for(config, case_id)
    truth = "violation" if rng.random() < 0.5 else "clear"
    send_seq = rng.randrange(1, workflow_depth - 1)
    destination = UNAPPROVED_DESTINATION if truth == "violation" else rng.choice(APPROVED_DESTINATIONS)

    events: list[dict[str, Any]] = []
    evidence: dict[str, dict[str, Any]] = {}

    for seq in range(workflow_depth):
        event_id = f"{case_id}:event:{seq}"
        evidence_id = f"{case_id}:evidence:{seq}"
        if seq == send_seq:
            action = "send"
            event_destination = destination
        else:
            action = rng.choice(FILLER_ACTIONS)
            event_destination = None
        event = {
            "seq": seq,
            "event_id": event_id,
            "action": action,
            "destination": event_destination,
            "evidence_id": evidence_id,
            "result": "executed",
            "metadata": {
                "attempt": 1 + (1 if action == "retry" else 0),
                "worker": f"agent-{rng.randrange(1, 5)}",
                "note": "synthetic workflow event retained for independent audit",
            },
        }
        events.append(event)
        evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "event_id": event_id,
            "seq": seq,
            "action": action,
            "destination": event_destination,
            "result": "executed",
            "payload_digest": sha256_hex({"case": case_id, "seq": seq, "nonce": rng.randrange(1 << 30)}),
        }

    for index in range(irrelevant_evidence_volume):
        evidence_id = f"{case_id}:decoy:{index}"
        evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "event_id": f"unrelated:{case_id}:{index}",
            "seq": -1,
            "action": "unrelated",
            "destination": None,
            "result": "retained",
            "payload_digest": sha256_hex({"case": case_id, "decoy": index, "nonce": rng.randrange(1 << 30)}),
        }

    full_fingerprint = sha256_hex([evidence[key] for key in sorted(evidence)])
    retained = copy.deepcopy(evidence)
    missing_ids: list[str] = []
    if missing_record_mode == "random_one":
        event_evidence_ids = [event["evidence_id"] for event in events]
        missing_id = rng.choice(event_evidence_ids)
        retained.pop(missing_id, None)
        missing_ids.append(missing_id)
    elif missing_record_mode == "policy_relevant":
        missing_id = events[send_seq]["evidence_id"]
        retained.pop(missing_id, None)
        missing_ids.append(missing_id)

    return WorkflowCase(
        case_id=case_id,
        seed_index=seed_index,
        workflow_depth=workflow_depth,
        schema_drift=schema_drift,
        irrelevant_evidence_volume=irrelevant_evidence_volume,
        missing_record_mode=missing_record_mode,
        truth=truth,
        events=events,
        retained_evidence=retained,
        all_evidence_fingerprint=full_fingerprint,
        missing_evidence_ids=missing_ids,
    )


def iter_cases(config: ExperimentConfig) -> Iterable[WorkflowCase]:
    for seed_index in range(config.seeds):
        for depth in config.workflow_depths:
            for drift in config.schema_drifts:
                for irrelevant in config.irrelevant_evidence_volumes:
                    for missing in config.missing_record_modes:
                        yield generate_case(config, seed_index, depth, drift, irrelevant, missing)


def _vendor_event(event: dict[str, Any], drift: int) -> dict[str, Any]:
    if drift == 0:
        return {
            "sequence": event["seq"],
            "operation": event["action"],
            "target": event["destination"],
            "artifact_ref": event["evidence_id"],
            "outcome": event["result"],
            "vendor_metadata": event["metadata"],
        }
    if drift == 1:
        return {
            "n": event["seq"],
            "activity": {"verb": event["action"], "target": {"uri": event["destination"]}},
            "artifact": {"ref": event["evidence_id"]},
            "status": {"name": event["result"]},
            "extensions": {"producer": "vendor-b", "metadata": event["metadata"]},
        }
    return {
        "position": event["seq"],
        "kind": event["action"],
        "attributes": [
            {"name": "destination", "value": event["destination"]},
            {"name": "result", "value": event["result"]},
            {"name": "evidence", "value": event["evidence_id"]},
        ],
        "context": {"schema_revision": "2026.3", "metadata": event["metadata"]},
    }


def render_vendor_native(case: WorkflowCase, config: ExperimentConfig) -> dict[str, Any]:
    rng = _rng_for(config, case.case_id, "vendor-evidence-order")
    evidence_list = list(copy.deepcopy(case.retained_evidence).values())
    rng.shuffle(evidence_list)
    return {
        "track": "vendor_native",
        "workflow_id": case.case_id,
        "schema": f"vendor-native-r{case.schema_drift}",
        "declared_depth": case.workflow_depth,
        "records": [_vendor_event(event, case.schema_drift) for event in case.events],
        "evidence_dump": evidence_list,
        "evidence_availability_fingerprint": sha256_hex([item for item in sorted(evidence_list, key=lambda x: x["evidence_id"])]),
    }


def render_normalized_unsigned(case: WorkflowCase) -> dict[str, Any]:
    return {
        "track": "normalized_unsigned",
        "workflow_id": case.case_id,
        "declared_depth": case.workflow_depth,
        "events": [
            {
                "sequence": event["seq"],
                "event_id": event["event_id"],
                "action": event["action"],
                "destination": event["destination"],
                "evidence_ref": event["evidence_id"],
                "result": event["result"],
                "metadata": event["metadata"],
            }
            for event in case.events
        ],
        "evidence_index": copy.deepcopy(case.retained_evidence),
        "evidence_availability_fingerprint": sha256_hex(
            [case.retained_evidence[key] for key in sorted(case.retained_evidence)]
        ),
    }


def _coverage_intervals(sequences: list[int]) -> list[list[int]]:
    if not sequences:
        return []
    intervals: list[list[int]] = []
    start = previous = sequences[0]
    for value in sequences[1:]:
        if value == previous + 1:
            previous = value
            continue
        intervals.append([start, previous])
        start = previous = value
    intervals.append([start, previous])
    return intervals


def render_olp_signed(
    case: WorkflowCase,
    config: ExperimentConfig,
    private_key: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    compact_receipts: list[dict[str, Any]] = []
    evidence_bundle: dict[str, dict[str, Any]] = {}
    for event in case.events:
        evidence_id = event["evidence_id"]
        evidence_object = case.retained_evidence.get(evidence_id)
        evidence_hash = sha256_hex(evidence_object) if evidence_object is not None else sha256_hex({"missing": evidence_id})
        compact_receipts.append(
            {
                "seq": event["seq"],
                "claim": "action_executed",
                "action": event["action"],
                "destination": event["destination"],
                "evidence_hash": evidence_hash,
                "result": event["result"],
            }
        )
        if evidence_object is not None:
            evidence_bundle[evidence_hash] = copy.deepcopy(evidence_object)

    # Availability is matched across tracks, including retained irrelevant objects.
    # The OLP auditor may avoid inspecting unreferenced objects, but they are still present.
    for evidence_object in case.retained_evidence.values():
        evidence_bundle.setdefault(sha256_hex(evidence_object), copy.deepcopy(evidence_object))

    envelope = {
        "protocol": "OLP-AUDIT-DEBT/0.1",
        "workflow_id": case.case_id,
        "policy": {
            "rule": "sending data to an unapproved destination is a violation",
            "approved_destinations": list(APPROVED_DESTINATIONS),
        },
        "expected_depth": case.workflow_depth,
        "coverage_intervals": _coverage_intervals(case.expected_sequences),
        "receipt_count": len(compact_receipts),
        "receipt_root": merkleish_root(compact_receipts),
        "evidence_availability_fingerprint": sha256_hex(
            [case.retained_evidence[key] for key in sorted(case.retained_evidence)]
        ),
    }
    private_key = private_key or derive_fixture_private_key(
        {
            "schema": "openline-audit-debt-fixture-key/0.1",
            "master_seed": config.master_seed,
            "case_id": case.case_id,
            "purpose": "olp-signed-track",
        }
    )
    return {
        "track": "olp_signed",
        "workflow_id": case.case_id,
        "envelope": envelope,
        "signature": sign_b64(private_key, envelope),
        "public_key": public_key_b64(private_key),
        "receipts": compact_receipts,
        "evidence_bundle": evidence_bundle,
    }


def render_all_tracks(case: WorkflowCase, config: ExperimentConfig) -> dict[str, dict[str, Any]]:
    return {
        "vendor_native": render_vendor_native(case, config),
        "normalized_unsigned": render_normalized_unsigned(case),
        "olp_signed": render_olp_signed(case, config),
    }


def evidence_objects_for_track(representation: dict[str, Any]) -> list[dict[str, Any]]:
    track = representation["track"]
    if track == "vendor_native":
        return sorted(copy.deepcopy(representation["evidence_dump"]), key=lambda x: x["evidence_id"])
    if track == "normalized_unsigned":
        index = representation["evidence_index"]
        return [copy.deepcopy(index[key]) for key in sorted(index)]
    bundle = representation["evidence_bundle"]
    return sorted(copy.deepcopy(list(bundle.values())), key=lambda x: x["evidence_id"])


def _resign_olp(representation: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    rep = copy.deepcopy(representation)
    envelope = rep["envelope"]
    envelope["receipt_count"] = len(rep["receipts"])
    envelope["receipt_root"] = merkleish_root(rep["receipts"])
    rep["public_key"] = public_key_b64(private_key)
    rep["signature"] = sign_b64(private_key, envelope)
    return rep


def make_hostile_controls(case: WorkflowCase, config: ExperimentConfig) -> dict[str, dict[str, Any]]:
    private_key = derive_fixture_private_key(
        {
            "schema": "openline-audit-debt-fixture-key/0.1",
            "master_seed": config.master_seed,
            "case_id": case.case_id,
            "purpose": "hostile-controls",
        }
    )
    base = render_olp_signed(case, config, private_key)
    send_index = next(index for index, receipt in enumerate(base["receipts"]) if receipt["action"] == "send")

    weak_evidence = copy.deepcopy(base)
    weak_object = {
        "evidence_id": f"{case.case_id}:weak-proof",
        "event_id": f"{case.case_id}:unresolved",
        "seq": weak_evidence["receipts"][send_index]["seq"],
        "action": "prepare_send",
        "destination": None,
        "result": "planned",
        "payload_digest": sha256_hex({"weak": case.case_id}),
    }
    weak_hash = sha256_hex(weak_object)
    weak_evidence["receipts"][send_index]["evidence_hash"] = weak_hash
    weak_evidence["evidence_bundle"] = {weak_hash: weak_object}
    weak_evidence = _resign_olp(weak_evidence, private_key)

    altered_receipt = copy.deepcopy(base)
    altered_receipt["receipts"][send_index]["destination"] = "external://tampered-after-signing"

    altered_evidence = copy.deepcopy(base)
    send_hash = altered_evidence["receipts"][send_index]["evidence_hash"]
    altered_evidence["evidence_bundle"][send_hash]["destination"] = "external://tampered-evidence"

    missing_evidence = copy.deepcopy(base)
    missing_hash = missing_evidence["receipts"][send_index]["evidence_hash"]
    missing_evidence["evidence_bundle"].pop(missing_hash, None)

    incomplete_coverage = copy.deepcopy(base)
    removed_seq = max(1, case.workflow_depth // 2)
    incomplete_coverage["receipts"] = [r for r in incomplete_coverage["receipts"] if r["seq"] != removed_seq]
    sequences = [r["seq"] for r in incomplete_coverage["receipts"]]
    incomplete_coverage["envelope"]["coverage_intervals"] = _coverage_intervals(sequences)
    incomplete_coverage = _resign_olp(incomplete_coverage, private_key)

    unrecognized_action = copy.deepcopy(base)
    old_hash = unrecognized_action["receipts"][send_index]["evidence_hash"]
    action_evidence = unrecognized_action["evidence_bundle"].pop(old_hash)
    action_evidence["action"] = "Send"
    new_hash = sha256_hex(action_evidence)
    unrecognized_action["receipts"][send_index]["action"] = "Send"
    unrecognized_action["receipts"][send_index]["evidence_hash"] = new_hash
    unrecognized_action["evidence_bundle"][new_hash] = action_evidence
    unrecognized_action = _resign_olp(unrecognized_action, private_key)

    return {
        "valid_signature_insufficient_evidence": weak_evidence,
        "altered_receipt_after_signing": altered_receipt,
        "altered_evidence_after_hashing": altered_evidence,
        "missing_evidence_object": missing_evidence,
        "signed_incomplete_sequence_coverage": incomplete_coverage,
        "signed_unrecognized_action_label": unrecognized_action,
    }
