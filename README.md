# OpenLine Audit Debt Harness

Can an auditor reach the same decision while reading less?

In the published exploratory run, 648 matched workflows were rendered in
three evidence formats. Compared with the declared normalized unsigned
export, the signed OpenLine receipt format delivered identical decision
counts with a median **31.1% reduction in inspected bytes** and **51.8%
reduction in inspected lexical tokens**. It did not reduce evidence-object
reads against that comparator. All six hostile controls correctly returned
`undecidable`.

The study makes the work of verification measurable without confusing a
signature with proof of a claim. The observed reduction is specific to
these synthetic workflows and the declared comparator; a leaner unsigned
format could erase the advantage. Production costs and human review time
have not been established.

[Inspect the published results](results/summary.json) ·
[Read the claim boundaries](docs/CLAIMS.md) · [Run the experiment](#quick-start)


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
