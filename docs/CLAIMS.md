# Claims and Boundaries

## Core testable claim

Portable, evidence-bound receipts may reduce the work required for an independent auditor to reach a correct policy decision.

## What each layer proves

- **Signature:** origin under the supplied public key and post-signature integrity.
- **Evidence hash:** the retrieved evidence object matches the committed object.
- **Evidence content:** whether the policy-relevant claim is actually proved.
- **Coverage check:** whether the expected event sequence is represented.

These are separate gates. Passing one does not imply the others.

The auditor also enforces a closed synthetic action vocabulary. An unknown or malformed action makes the policy decision `undecidable`; the evaluator never treats an unrecognized label as an irrelevant event.

## Forbidden overclaim

A valid signature does not prove truth. A complete chain does not prove sufficient evidence. A synthetic work reduction does not establish production cost savings.

## Falsifier

With retention and evidence availability matched, OLP yields no meaningful improvement in correct decisions per measured unit of work.

No combined “Audit Debt score” is produced because weights would conceal the tradeoffs the experiment is meant to expose.

## Comparator sensitivity

The measured work advantage depends on the declared normalized schema. A leaner unsigned export may erase the byte or token advantage. That is a feature of the falsifier, not an implementation error.
