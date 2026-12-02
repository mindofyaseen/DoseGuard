# ADR-002: IAM Explicit Deny on the Controlled Substance Vault

**Status:** Accepted  
**Date:** 2026-12-02

## Context

Schedule II controlled substances (`Oxycodone`, `Adderall`, `Morphine`, `Fentanyl`, `Hydromorphone`) must never be dispensed autonomously by an AI agent. Relying solely on application code or LLM instructions leaves an engineering risk if code is misconfigured.

## Decision

1. Isolate Schedule II records in a dedicated DynamoDB table (`doseguard-controlled-vault`).
2. Attach an explicit `Effect: Deny` IAM policy statement to `DoseGuardActionGroupRole` denying `dynamodb:PutItem`, `dynamodb:UpdateItem` and `dynamodb:DeleteItem` on `DoseGuardControlledVault.Arn`, plus `dynamodb:UpdateItem` and `dynamodb:DeleteItem` on `DoseGuardPharmacistQueue.Arn`.
3. Expose `GET /api/iam-proof` so any auditor can execute a live write probe and observe AWS IAM returning `AccessDeniedException`.

## Consequences

- Dispensing a Schedule II controlled substance or approving a pharmacist ticket from the AI tool role is structurally impossible at the AWS IAM control plane.
