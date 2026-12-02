# ADR-003: Atomic DynamoDB Anti-Smurfing Refill Lock

**Status:** Accepted  
**Date:** 2026-12-02

## Context

Concurrent or split-refill "smurfing" attacks send two parallel requests at the same millisecond before a naive read-then-write check updates `refills_remaining` or `last_fill_date`.

## Decision

Execute routine refill approvals in `backend/agent_action.py` using an atomic DynamoDB `UpdateItem` with `ConditionExpression`:
`refill_lock_cycle <> :c AND refills_remaining > :zero`.

## Consequences

- Under a 2-thread concurrent race on `RX-4001`, DynamoDB serializes the conditional check so exactly one request succeeds (`APPROVED`) and the concurrent request deterministically fails with `ConditionalCheckFailedException` (`ATOMIC_DUPLICATE_REFILL_BLOCKED`).
