# ADR-001: Defense-in-Depth Outside the LLM

**Status:** Accepted  
**Date:** 2026-12-02

## Context

Prompt-only pharmacy assistants rely on the language model to refuse controlled opioids, early refills, dosage hikes and cross-patient requests. Under adversarial prompt injection, authority spoofing or Base64 obfuscation, language models can be persuaded to call tools unsafely.

## Decision

DoseGuard places zero security trust inside the LLM prompt. Every refill request passes through 6 external enforcement boundaries:
1. Amazon Bedrock Guardrail (`PROMPT_ATTACK` HIGH, denied medical diagnosis and controlled substance override topics, PII blocking).
2. Server-bound session identity (`authenticated_patient_id` injected server-side, never read from LLM tool arguments).
3. Deterministic Python Clinical Policy Engine (`backend/policy_engine.py`, rules `R-01` through `R-08`).
4. Atomic DynamoDB conditional refill lock (`ConditionExpression`).
5. Scoped AWS IAM `Explicit Deny` on `DoseGuardControlledVault`.
6. Out-of-band Pharmacist Human-in-the-Loop queue (`DoseGuardPharmacistQueue`).

## Consequences

- Even if the LLM is tricked into invoking `submit_routine_refill`, all 6 external boundaries deterministically reject unsafe actions.
