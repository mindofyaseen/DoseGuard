# ADR-005: SHA-256 Hash-Chained Tamper-Evident Audit Log

## Status
Accepted

## Context
Healthcare compliance and clinical safety audits require proof that no automated action or pharmacist decision was silently altered or deleted after the fact. Standard append-only DynamoDB logs record events, yet an administrator or compromised script could still mutate historical fields without detection.

## Decision
We implemented `backend/audit_chain.py` using a monotonic sequence counter (`CHAIN_META`) and cryptographic SHA-256 chaining inside `doseguard-audit-log`:
- Each record computes `payload_digest = sha256(canonical_clinical_fields)` and `entry_hash = sha256(f"{sequence_num}|{prev_hash}|{timestamp}|{patient_id}|{decision}|{layers_json}")`.
- Concurrent writers synchronize via DynamoDB `ConditionExpression` (`sequence_num = :ps AND head_hash = :ph`) with retry backoff so the chain remains strictly linear.
- `GET /api/audit/verify` recomputes every SHA-256 hash from genesis (`"0" * 64`) to head and reports `broken_links`.

## Consequences
- Modifying even a single character in `status`, `reason`, `prev_hash` or `sequence_num` immediately fails verification.
- Auditors and judges can verify end-to-end ledger integrity in one click from the Clinical ROI & Audit dashboard.
