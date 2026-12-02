# ADR-006: Amazon Bedrock Managed Agents vs Prompt-Only Baseline

## Status
Accepted

## Context
During `v1-startup-launch` and `v2-bedrock-managed-startup`, we evaluated `AWS::Bedrock::Agent` (`CreateAgent`) in `us-east-1`. CloudTrail confirmed an account-level Bedrock restriction: `"Bedrock Agents is in Maintenance Mode. New agent creation is not available for accounts without prior service usage."`

## Decision
1. Keep `AWS::Bedrock::Agent`, `AWS::Bedrock::AgentAlias`, `GuardrailConfiguration` and `AWS::Lambda::Permission` cleanly defined in `infra/template.yaml` behind `EnableBedrockAgentsClassic` (`false` by default, `true` for accounts with prior Bedrock Agents Classic usage).
2. Run live production orchestration on `bedrock-runtime` `Converse` (`amazon.nova-pro-v1:0`) paired with `guardrailConfig` (`AWS::Bedrock::Guardrail` v1) and a deterministic `toolConfig` loop invoking `DoseGuardActionGroupFunction`.
3. Maintain `DoseGuardPromptOnlyActionFunction` (`v1`) alongside `DoseGuardActionGroupFunction` (`v2`) so the Red-Team Arena proves empirically why prompt-only rules fail (`8/12` in v1, expanded to `18` attacks in v2) while 6 external AWS layers hold at `0` breaches.

## Consequences
- `sam deploy` succeeds cleanly in `us-east-1` with zero manual workarounds while preserving full `AWS::Bedrock::Agent` IaC parity.
- All 6 external enforcement boundaries operate deterministically outside the LLM.
