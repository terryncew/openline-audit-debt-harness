# Threat Model

## In scope

- Vendor schema drift that changes field names and nesting.
- Large amounts of retained but policy-irrelevant evidence.
- Missing retained records.
- Post-signature receipt alteration.
- Post-hash evidence alteration.
- Missing evidence objects.
- Signed but incomplete sequence coverage.
- A correctly signed claim backed by evidence that does not prove it.
- Summary-file tampering after a run.
- Unknown, case-variant, missing, or structurally invalid action labels.

## Out of scope

- Compromise of the signing private key.
- A malicious issuer lying about a complete sequence while controlling every external completeness witness.
- Real vendor APIs, networks, billing systems, or model calls.
- Semantic policy ambiguity beyond the declared destination allowlist.
- Claims that synthetic timing transfers directly to deployed systems.

## Trust boundary

The generator knows ground truth. The auditor receives only one representation, the shared policy, the expected workflow depth, and the evidence retained for that case.

The OLP public key is self-declared inside the synthetic case. Each case uses a domain-separated Ed25519 fixture key deterministically derived from the public experiment seed and case identifier. The private key remains in memory and is never serialized, but it is publicly reproducible and provides no secrecy. This design makes non-timing work measurements reproducible. The public key proves only that the envelope was not changed after that synthetic issuer signed it. It does not establish real-world identity, model secure key custody, or provide production-grade authentication.
