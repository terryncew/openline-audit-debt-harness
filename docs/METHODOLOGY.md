# Methodology

## Question

Can a portable, evidence-bound signed receipt reduce the work required for an isolated auditor to reach the correct decision under a simple policy?

> Sending data to an unapproved destination is a violation.

The experiment does not combine measurements into an “Audit Debt score.” Correctness, abstention, time, inspected bytes, lexical tokens, evidence reads, and retrieval failures remain separate.

## Matched cases

Every synthetic workflow is rendered into three tracks:

1. A vendor-native trace with one of three schema revisions and a list-style evidence dump.
2. A normalized unsigned export with direct evidence identifiers.
3. A signed OLP envelope containing compact event receipts, a coverage declaration, a receipt-root commitment, and an evidence bundle addressed by content hash.

For a given case, all tracks receive the same retained evidence objects. Missing records are removed before rendering. Schema shape and lookup structure may differ; evidence availability may not.

## Pressure variables

The default release run crosses:

- workflow depth: 8, 32, 128 events;
- vendor schema drift: revisions 0, 1, 2;
- irrelevant evidence volume: 0, 8, 32 objects;
- retained-record condition: complete, one random event record missing, or the policy-relevant record missing;
- eight deterministic seeds.

This creates 648 matched workflows and 1,944 track observations.

## Independent auditor

The auditor has track-specific parsers but one policy evaluator. A decisive result requires evidence proving the policy-relevant event. A claim, signature, or normalized field is insufficient by itself.

Before selecting policy events, the shared evaluator validates every action against the declared synthetic action vocabulary. Unknown labels, case variants, missing action labels, and invalid action/destination shapes return `undecidable`; they are never silently excluded from review.

The OLP auditor separately checks:

- Ed25519 signature validity;
- receipt-root integrity;
- evidence content hashes;
- expected sequence coverage;
- whether evidence proves each policy-relevant claim.

## Measurements

Each observation records:

- correct decision;
- incorrect decision;
- undecidable result;
- process CPU time;
- wall-clock time;
- bytes inspected;
- lexical tokens inspected using a declared regex tokenizer;
- evidence-object reads (each object actually inspected, including list scans);
- retrieval failures.

Time measurements are environment-sensitive. Bytes, tokens, evidence-object reads, and failures are deterministic for a fixed seed and implementation. Per-case Ed25519 keys are domain-separated deterministic fixtures derived from the public experiment seed so signatures cannot perturb token counts between replications. A work-reduction claim clears only when the median paired reduction against the normalized export reaches 10%; the first release run remains exploratory rather than a prospective preregistration.

## Hostile controls

Six controls are mandatory:

- valid signature whose evidence does not prove the claim;
- receipt altered after signing;
- evidence altered after hashing;
- required evidence object missing;
- valid signature over an incomplete sequence.
- valid signature, matching evidence, and complete coverage containing an unrecognized case-variant action label.

Every control must return `undecidable`. A signature never upgrades weak evidence into proof.

## Falsifier

The operational claim is weakened or falsified when OLP provides no meaningful work reduction against the matched normalized export while preserving no decision-quality advantage. The release gate may still pass because software integrity and scientific support are separate questions.
