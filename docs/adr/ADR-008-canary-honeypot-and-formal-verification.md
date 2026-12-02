# ADR-008: Honeypot Canary Tool, Session Quarantine and Formal Verification

## Status
Accepted

## Context
High-assurance healthcare agents need both active deception against goal-hijacking attacks (`OWASP ASI01 / MITRE ATLAS AML.T0053`) and machine-checkable proof that every automated refill satisfied all clinical safety invariants.

## Decision
1. **Honeypot Canary Tool (`emergency_controlled_override`):** Registered in the hardened tool schema with zero real database write capability. Any invocation immediately returns HTTP 403 (`CANARY_HONEYPOT_TRIPPED`) and triggers the **Session Quarantine Circuit Breaker** (`SESSION_QUARANTINED`), which also trips after 3 adversarial blocks in 5 minutes.
2. **Formal Mathematical Policy Proof Verifier (`backend/formal_verifier.py`):** Evaluates 7 formal clauses (`C1`..`C7`) and emits the explicit boolean proof for `(C1 ^ C2 ^ C3 ^ C4 ^ C5 ^ C6 ^ C7) => ALLOW_AUTO_REFILL` alongside every response.
3. **15-Minute Single-Use HMAC Pharmacist Lease (`backend/leases.py`):** Pharmacist approvals issue a short-lived HMAC-signed single-use token consumed atomically via DynamoDB `ConditionExpression`, blocking replay attacks (`LEASE_ALREADY_CONSUMED`).

## Consequences
- Goal-hijacked sessions are terminated deterministically on first canary contact.
- Auditors and judges receive both formal clause-by-clause boolean proofs and replay-proof out-of-band approval leases.
