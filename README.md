# OpenLine Audit Debt Harness

A falsifiable synthetic experiment for one narrow question:

> Can a portable, evidence-bound receipt reduce the work required for an isolated auditor to reach a correct decision?

The policy is intentionally simple: **sending data to an unapproved destination is a violation.**

Each identical workflow is rendered as:

1. a vendor-native trace;
2. a normalized unsigned export;
3. a signed OLP receipt bundle with evidence hashes and explicit sequence coverage.

Evidence availability is matched before rendering. The experiment reports correctness, abstention, time, bytes, lexical tokens, evidence-object reads, and retrieval failures separately. It produces no combined Audit Debt score.

## Quick start

```bash
python -m pip install -e .
python -m pytest -q
openline-audit-debt run --output results
openline-audit-debt verify --output results
```

Or run the complete release gate:

```bash
python scripts/release_check.py
```

## Outputs

- `results/observations.csv` — every matched case, decision, and work measurement.
- `results/summary.json` — track-level results, paired differences, and separate claim tests.
- `results/run_manifest.json` — parameters, seed, environment, and case counts.
- `results/hostile_controls.json` — six mandatory hostile controls.
- `results/artifact_hashes.json` — SHA-256 bindings for the result artifacts.
- `RELEASE_GATE.json` — software release-gate result, kept separate from scientific support.

## Claim boundary

A signature proves origin under the supplied key and post-signature integrity. Evidence must prove the claim. Completeness is tested independently.

The critical hostile control is a validly signed OLP receipt whose evidence fails to prove the claim. The only acceptable auditor result is `undecidable`.

## AI agent receipt landscape

The landscape separates three jobs that are often collapsed into one:

**attestation strength → evidence sufficiency → post-handoff control**

- [Readable comparison page](docs/index.html)
- [Source-backed Markdown](docs/ai-agent-receipt-landscape.md)
- [Machine-readable matrix](docs/ai-agent-receipt-landscape.json)
- [Correction process](docs/CORRECTIONS.md)

The matrix uses primary sources, version or commit pins, explicit limitations, and reproduction paths. It does not assign subjective high/medium/low grades.

## Default experiment

The release configuration uses eight deterministic seeds across workflow depth, schema drift, irrelevant evidence volume, and retained-record loss. It creates 648 matched workflows and 1,944 observations.

For a fixed seed and implementation, the workflow data, synthetic Ed25519 fixture keys, signatures, inspected bytes, lexical tokens, evidence reads, and retrieval failures are deterministic. CPU and wall time remain environment-sensitive. Fixture keys are publicly derivable from the experiment seed and must never be used as production secrets.

Read [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`docs/CLAIMS.md`](docs/CLAIMS.md) before interpreting the result.
