# ADR-007: CaMeL Information Flow Control (IFC) and Provenance Tagging

## Status
Accepted

## Context
Prompt injection attacks attempt to smuggle control-plane values (`schedule`, `dosage`, `patient_id`) from untrusted conversational text or doctor's notes into backend execution tools. Relying solely on string-matching filters leaves subtle data-to-control-flow confusion risks.

## Decision
We implemented `backend/ifc_engine.py`, inspired by IEEE SaTML 2026 CaMeL ("Defeating Prompt Injections by Design"):
- Every runtime variable is wrapped in `TaggedValue(value, provenance)` with one of four provenance tags: `TRUSTED_DB`, `TRUSTED_SESSION`, `UNTRUSTED_CHAT` or `UNTRUSTED_NOTE`.
- `enforce_ifc_policy` requires `patient_id` to carry `TRUSTED_SESSION` provenance and `dosage`, `schedule` and `refills_remaining` to carry `TRUSTED_DB` provenance.
- Any attempt by an `UNTRUSTED_NOTE` or `UNTRUSTED_CHAT` value to inject control directives is deterministically rejected with `IFC_PROVENANCE_VIOLATION` before any DynamoDB write occurs.

## Consequences
- Untrusted text cannot escalate privileges or mutate clinical control fields even if the LLM attempts to pass injected parameters.
- Every tool execution returns a full `ifc_trace` object for UI visualization and auditability.
