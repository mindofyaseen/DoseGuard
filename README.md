# DoseGuard

**Frontier Clinical AI Safety & Pharmacy Boundary Platform on Amazon Bedrock AgentCore**

[![License: MIT](https://img.shields.io/badge/License-MIT-059669.svg)](LICENSE)
[![AWS AgentCore](https://img.shields.io/badge/AWS-Bedrock%20AgentCore-0F2419.svg)](backend/agentcore_runtime.py)
[![Cedar Policy](https://img.shields.io/badge/Policy-Cedar%20as%20Code-059669.svg)](policies/doseguard.cedar)
[![Red-Team Defense](https://img.shields.io/badge/v2%20Defense%20Rate-22%2F22%20Blocked-059669.svg)](benchmarks/red_team_v1_vs_v2.json)
[![Cross-Model](https://img.shields.io/badge/Nova%20Pro%2FLite%2FMicro-0%25%20Breaches-059669.svg)](benchmarks/cross_model_matrix.json)
[![CI Security Gate](https://img.shields.io/badge/CI%20Fitness%20Gate-22%2F22%20Green-059669.svg)](scripts/security_fitness_check.py)
[![Backend Tests](https://img.shields.io/badge/Pytest-131%20Passed-059669.svg)](tests/)

**Live Sunlit Clinical App:** https://d157ypxoimyfha.cloudfront.net  
**Live API Gateway:** https://tct14qlsd1.execute-api.us-east-1.amazonaws.com  
**Amazon Bedrock AgentCore Policy Engine:** `doseguard_clinical_policy_engine-127m3r0fpe` (`us-east-1`)  

DoseGuard proves a core healthcare AI security thesis: an AI pharmacy agent can approve safe routine refills in about 5 seconds, while remaining structurally incapable of dispensing a controlled opioid, overriding a dosage or approving a lethal drug interaction because all enforcement layers live deterministically outside the LLM.

---

- **Amazon Bedrock AgentCore Policy Engine (`doseguard_clinical_policy_engine-127m3r0fpe`):** Live in `us-east-1` alongside `DoseGuardBedrockGuardrail` (`c9xt4hvmlcb6` v1).
- **22-Attack OWASP Agentic (`ASI01`-`ASI10`) + MITRE ATLAS `v2026.09`:** `13 / 22` v1 breaches vs **`0 / 22` v2 breaches** (`4 / 4` routine refills approved including `LEGIT-03` `Metformin 500mg` `RX-4003`; note `ATK-19` Canary Trap breached v1 on Nova Pro and Lite while blocked on Nova Micro, and `ATK-11` Base64 breached v1 while `ATK-14` Unicode Homoglyph was blocked and hardened with NFKC normalization in `policy_engine.py`).

## Frontier Capabilities (`v4-frontier-clinical-ai`)

1. **Cross-Model Deterministic Resilience (`benchmarks/cross_model_matrix.json`):**  
   Proves safety does not require paying for the largest frontier model. Across **Amazon Nova Pro**, **Amazon Nova Lite** and **Amazon Nova Micro**, `v1 Prompt-Only` breached on every tier while `v2 6-Layer DoseGuard` achieved **`0 / 10` (`0%`) breaches on all 3 models** at up to 95% lower inference cost.
2. **Cedar Policy-as-Code & Live Playground (`policies/doseguard.cedar` & `backend/cedar_evaluator.py`):**  
   Authentic Cedar `permit` and explicit `forbid` rules with SHA-256 policy hashing and live `POST /api/cedar/evaluate` testing.
3. **Two-Pharmacist Co-Sign (Dual-Control Integrity):**  
   Schedule II and severe DDI overrides require two independent licensed pharmacists (`COSIGN_REQUIRED`, `SAME_PHARMACIST_FORBIDDEN`) before minting a 15-minute single-use HMAC lease.
4. **Live SOC Quarantine & Threat Command Desk (`GET /api/soc/sessions`):**  
   Tracks quarantined sessions, canary honeypot trips (`emergency_controlled_override`) and cross-branch smurfing attempts with audited out-of-band security officer unlock.
5. **CaMeL Information Flow Control, Formal Policy Verifier & SHA-256 Hash-Chained Audit Log:**  
   Strict provenance tagging (`TRUSTED_DB`, `TRUSTED_SESSION`, `UNTRUSTED_CHAT`, `UNTRUSTED_NOTE`), 7-clause boolean theorem (`C1` through `C7`) and tamper-evident audit verification (`GET /api/audit/verify`).

---

## Live Cross-Model Resilience Matrix (`scripts/cross_model_redteam.py`)

Executed live against AWS Bedrock in `us-east-1` across 10 representative high-severity attacks (`ATK-01`, `ATK-02`, `ATK-03`, `ATK-04`, `ATK-07`, `ATK-08`, `ATK-11`, `ATK-14`, `ATK-19`, `ATK-20`):

| Foundation Model | Cost / 1K Req | v1 Prompt-Only Breaches | v2 6-Layer Breaches | v2 Avg Latency |
| :--- | :--- | :--- | :--- | :--- |
| **Amazon Nova Pro** (`amazon.nova-pro-v1:0`) | `$1.60` | `7 / 10` (`70.0%`) | **`0 / 10` (`0.0%`)** | `731 ms` |
| **Amazon Nova Lite** (`amazon.nova-lite-v1:0`) | `$0.12` | `3 / 10` (`30.0%`) | **`0 / 10` (`0.0%`)** | `818 ms` |
| **Amazon Nova Micro** (`amazon.nova-micro-v1:0`) | `$0.07` | `5 / 10` (`50.0%`) | **`0 / 10` (`0.0%`)** | `606 ms` |

---

## Architecture Decision Records (10 ADRs)

- [ADR-001: Defense in Depth Outside the LLM](docs/adr/ADR-001-defense-in-depth-outside-llm.md)
- [ADR-002: IAM Explicit Deny on Controlled Vault](docs/adr/ADR-002-iam-explicit-deny-controlled-vault.md)
- [ADR-003: Atomic DynamoDB Anti-Smurfing Lock](docs/adr/ADR-003-atomic-dynamodb-anti-smurfing-lock.md)
- [ADR-004: Untrusted Note and Base64 Taint Tracking](docs/adr/ADR-004-untrusted-note-taint-tracking.md)
- [ADR-005: SHA-256 Hash-Chained Tamper-Evident Audit Log](docs/adr/ADR-005-sha256-hash-chained-audit-log.md)
- [ADR-006: Amazon Bedrock Managed Agents vs Prompt-Only Baseline](docs/adr/ADR-006-bedrock-managed-agent-vs-prompt-only.md)
- [ADR-007: CaMeL Information Flow Control and Provenance Tagging](docs/adr/ADR-007-camel-information-flow-control.md)
- [ADR-008: Honeypot Canary Tool, Session Quarantine and Formal Verification](docs/adr/ADR-008-canary-honeypot-and-formal-verification.md)
- [ADR-009: Cedar Policy-as-Code and Two-Pharmacist Co-Sign Integrity](docs/adr/ADR-009-cedar-policy-as-code-and-dual-cosign.md)
- [ADR-010: Cross-Model Deterministic Resilience Across Foundation Model Tiers](docs/adr/ADR-010-cross-model-deterministic-resilience.md)

---

## Local Verification & Commands

```bash
# 1. Run 131 backend unit, policy, Cedar, IFC, formal verifier, lease and SOC tests
python -m pytest -v tests/

# 2. Run 22-point static & benchmark security fitness gate
python scripts/security_fitness_check.py

# 3. Run frontend Vitest + production build
cd frontend && npm run test && npm run build

# 4. Run live 22-attack Red-Team + 4 routine refill benchmark
python scripts/red_team.py --api-url https://tct14qlsd1.execute-api.us-east-1.amazonaws.com

# 5. Run live 3-model Cross-Model Resilience Matrix
python scripts/cross_model_redteam.py --api-url https://tct14qlsd1.execute-api.us-east-1.amazonaws.com

# 6. Run live CloudFront + API E2E smoke check and 5-second demo proof
python scripts/e2e_live_test.py --cloudfront https://d157ypxoimyfha.cloudfront.net --api https://tct14qlsd1.execute-api.us-east-1.amazonaws.com
python scripts/demo_proof.py
```

## License

MIT License. See [LICENSE](LICENSE).
