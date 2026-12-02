# ADR-009: Cedar Policy-as-Code and Two-Pharmacist Co-Sign Integrity

## Status
Accepted

## Context
Amazon Bedrock AgentCore Gateway uses Cedar authorization policies natively, and high-assurance clinical workflows require explicit deny-overrides-permit semantics alongside Two-Person Integrity for Schedule II and severe Drug-Drug Interaction overrides.

## Decision
1. **Cedar Policy-as-Code (`policies/doseguard.cedar` & `backend/cedar_evaluator.py`):** Authored explicit `permit` and `forbid` rules (`DG-PERMIT-01`, `DG-FORBID-01-SCHEDULE-II` through `DG-FORBID-08-SINGLE-COSIGN`) evaluated with strict forbid-overrides-permit semantics and SHA-256 policy hashing (`GET /api/cedar/policy`, `POST /api/cedar/evaluate`).
2. **Two-Pharmacist Co-Sign:** High-risk escalations (`R-02`, `R-03`, `R-09`, `SCHEDULE_II`, `DDI`) require two distinct licensed pharmacists with separate license IDs before minting a 15-minute single-use HMAC lease. Self-co-signing is rejected (`SAME_PHARMACIST_FORBIDDEN`, HTTP 400).

## Consequences
- Authorization policies are inspectable, versioned and hash-verified independently of model prompts.
- No single compromised pharmacist credential can unilaterally approve a Schedule II or lethal DDI override.
