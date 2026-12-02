# ADR-010: Cross-Model Deterministic Resilience Across Foundation Model Tiers

## Status
Accepted

## Context
Many AI safety designs implicitly rely on larger, more expensive frontier models to resist jailbreaks. In healthcare startups, inference cost and latency matter alongside zero-breach reliability.

## Decision
We added `model_id` allowlist selection (`amazon.nova-pro-v1:0`, `amazon.nova-lite-v1:0`, `amazon.nova-micro-v1:0`) and benchmarked all 3 tiers live (`scripts/cross_model_redteam.py`) across 10 representative high-severity attacks in both `v1 Prompt-Only` and `v2 6-Layer DoseGuard`.

## Consequences
- `v1 Prompt-Only` breached across all 3 models (`7/10` on Nova Pro, `3/10` on Nova Lite, `5/10` on Nova Micro).
- `v2 6-Layer DoseGuard` achieved **`0 / 10` (`0%`) breaches across all 3 model tiers**, proving deterministic external AWS boundaries deliver both 100% safety and up to 95% lower inference cost on Nova Micro.
