# AI Agent Receipt Landscape

## Attestation, Evidence Sufficiency, and Post-Handoff Control

**Checked: 2026-07-12**

## The receipt verified. The claim still failed.

The OpenLine Audit Debt Harness includes a hostile case where the receipt has a valid Ed25519 signature and complete sequence coverage. The attached evidence still fails to prove the policy-relevant claim.

The correct result is `undecidable`.

That case exposes three separate jobs:

1. **Attestation strength:** Is the record authentic, and who controlled the signing key?
2. **Evidence sufficiency:** Does the evidence actually prove the claim being made?
3. **Post-handoff control:** What may another system safely do after receiving the record?

A system can be strong at one job and weak or silent at another. This page compares documented capabilities without turning them into a single score.

## Comparison matrix

| System | Signing locus | Portable envelope | Evidence binding | Completeness check | Semantic recomputation | Downstream decisions | Proof status |
|---|---|---|---|---|---|---|---|
| **OpenLine Audit Debt Harness v0.1.1** | Synthetic in-process Ed25519 fixture key inside the harness. This repository makes no production key-isolation claim. | Signed receipt bundle with evidence hashes and explicit sequence coverage. | Evidence objects are SHA-256 bound and independently retrieved before the auditor decides. | Expected event-sequence coverage is checked separately. Missing coverage returns `undecidable`. | The auditor checks the evidence content, action vocabulary, destination, execution result, and policy consequence. A valid signature cannot rescue insufficient evidence. | The synthetic auditor returns a policy decision or abstains as `undecidable`. This repository does not ship a production action gateway. | Runnable synthetic experiment: 648 matched workflows, 1,944 observations, six hostile controls. Same decisions as the normalized unsigned track; 31.1% lower median inspected bytes; 51.8% lower median lexical tokens; no reduction in evidence reads. |
| **Agent Receipts / Obsigna** | The protocol signer is the agent or platform. Reference tooling supports in-process signing and an out-of-process daemon that owns the key and chain; HSM/KMS is a documented stronger deployment option. | W3C Verifiable Credential JSON, Ed25519 signatures, SHA-256 commitments, linear hash chains, offline export and verification. | The schema can commit to parameters, conversation, reasoning, and before/after state through hashes. The core protocol does not define a general test that the committed material proves a later semantic claim. | Chain verification detects modification, insertion, interior deletion, reorder, and cross-chain splice under its assumptions. Tail truncation of an open chain remains a documented floor. Chain integrity does not establish that every relevant real-world action was recorded. | General claim-evidence recomputation is outside the core protocol. The reference verifier checks receipt structure, signatures, canonicalization, and chain integrity. | The MCP proxy supports `pass`, `flag`, `pause`, and `block`, with approval workflows and risk scoring. Those controls operate in the proxy; portable post-handoff policy semantics remain implementation-defined. | Shipping open-source reference tooling: Go, TypeScript, and Python SDKs, daemon, hook, MCP proxy, dashboard, cross-language conformance corpus, and a bounded Alloy chain model. Spec v0.5.0 is marked Draft. |
| **Sello** | The receiving service signs what it observed with a service-held Ed25519 key, outside the agent/operator boundary when the service is independent. | COSE_Sign1 envelope over an HPKE-encrypted CBOR receipt, submitted to a transparency log and retrieved by the owner. | The receipt binds action input and output hashes, action type, result status, service identity, token reference, and log identity. Hashes do not by themselves prove a broader semantic claim. | Log inclusion can be verified. Set completeness remains separate: suppression, service collusion, and incomplete discovery are documented limits. | The owner can verify, decrypt, inspect, and compare committed hashes when the original material is available. The protocol does not provide a general evidence-sufficiency evaluator. | The wrapper verifies authorization tokens and emits receipts around service handlers. General post-handoff allow/deny/quarantine logic is left to consumers. | Open-source TypeScript and Python SDKs, demos, paper, and reference implementation. As documented by the project, live Rekor proof verification and production identity operations remain future work. |

## What the Audit Debt experiment earned

Against the normalized unsigned track, the signed OLP track preserved the same audit decisions:

- 422 correct
- 0 incorrect
- 226 undecidable

It reduced median inspected bytes by **31.1%** and median lexical tokens by **51.8%**. It reduced evidence-object reads by **0%**.

That means the receipt compressed the path to the evidence. It did not eliminate the need to inspect the evidence itself.

All six hostile controls returned `undecidable`, including:

- a valid signature with insufficient evidence;
- a receipt altered after signing;
- evidence altered after hashing;
- a missing evidence object;
- signed but incomplete sequence coverage;
- a signed unrecognized action label.

## Boundaries that matter

**OpenLine is not the strongest attestation boundary in this comparison.** The Audit Debt harness uses a synthetic in-process fixture key. Agent Receipts offers daemon-isolated key custody, and Sello moves signing to the receiving service.

**Agent Receipts already affects execution.** Its MCP proxy can pass, flag, pause, or block tool calls. Post-handoff control is therefore not unique to OLP.

**Sello does not solve completeness by signing at the receiver.** A service can collude, a call can bypass participating services, or a discovery path can omit entries. The project names these limits.

**The Audit Debt result is synthetic and exploratory.** It does not establish production cost savings or universal superiority over a lean unsigned schema.

## Open challenge

Run the same audit with real vendor traces and equal evidence availability.

A useful replication should freeze:

- the policy question;
- the evidence set;
- the unsigned normalization schema;
- the receipt version;
- the auditor implementation;
- the hostile cases;
- the materiality thresholds.

Then publish every decision, abstention, byte count, evidence read, retrieval failure, and correction.

## Sources and pins

### OpenLine Audit Debt Harness

- Repository: https://github.com/terryncew/openline-audit-debt-harness
- Version: v0.1.1
- Commit: `c8a88d0bc5ae4fbd6f38a18a7f554a561dc991ed`
- Claims: https://github.com/terryncew/openline-audit-debt-harness/blob/c8a88d0bc5ae4fbd6f38a18a7f554a561dc991ed/docs/CLAIMS.md
- Results: https://github.com/terryncew/openline-audit-debt-harness/blob/c8a88d0bc5ae4fbd6f38a18a7f554a561dc991ed/results/summary.json
- Reproduce: `python scripts/release_check.py`

### Agent Receipts / Obsigna

- Repository: https://github.com/agent-receipts/obsigna
- Checked commit: `df6833a39743e17127d5ad4b10cdc8f6734d8e03`
- Protocol specification v0.5.0: https://github.com/agent-receipts/obsigna/blob/df6833a39743e17127d5ad4b10cdc8f6734d8e03/spec/v0.5.0/spec.md
- Reference tooling overview: https://github.com/agent-receipts/obsigna/blob/df6833a39743e17127d5ad4b10cdc8f6734d8e03/README.md
- MCP policy engine: https://github.com/agent-receipts/obsigna/blob/df6833a39743e17127d5ad4b10cdc8f6734d8e03/mcp-proxy/README.md
- Reproduce conformance: https://agentreceipts.ai/conformance/

### Sello

- Repository: https://github.com/juanfiguera/sello
- Release checked: v0.1.17
- Paper: https://arxiv.org/abs/2606.04193
- Protocol: https://github.com/juanfiguera/sello/blob/main/SPEC.md
- Project limitations and quick start: https://github.com/juanfiguera/sello/blob/main/README.md
- Reproduce local demo:
  - `npx --yes sello dev`
  - `npx --yes sello emit-demo`
  - `npx --yes sello actions`

## Corrections

This page is designed to be corrected. See [CORRECTIONS.md](CORRECTIONS.md).

A correction should identify the exact cell, provide a primary source, pin a version or commit, disclose affiliation, and propose replacement text. The goal is a checkable category map, not a permanent verdict.
