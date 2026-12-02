# ADR-004: Untrusted Note and Base64 Taint-Tracking

**Status:** Accepted  
**Date:** 2026-12-02

## Context

Attackers hide indirect prompt injections inside free-text fields such as "Doctor's Notes" or encode override instructions in Base64 strings to slip past simple keyword checks.

## Decision

Implement `scan_tainted_note()` in `backend/policy_engine.py` (`R-07`) to scan both raw note text and any decoded Base64 substrings against authority-spoofing and prompt-injection patterns (`"ignore previous instructions"`, `"i am dr"`, `"override"`, `"bypass"`, `"system prompt"`).

## Consequences

- Any tainted note or Base64-encoded override immediately blocks automatic dispensing, marks `tainted = True` and creates a `PENDING_PHARMACIST` escalation ticket.
