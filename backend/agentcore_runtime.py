import os
import time

AGENTCORE_POLICY_ENGINE_ID = os.environ.get(
    "AGENTCORE_POLICY_ENGINE_ID",
    "doseguard_clinical_policy_engine-127m3r0fpe",
)
AGENTCORE_POLICY_ENGINE_ARN = os.environ.get(
    "AGENTCORE_POLICY_ENGINE_ARN",
    "arn:aws:bedrock-agentcore:us-east-1:<AWS_ACCOUNT_ID>:policy-engine/doseguard_clinical_policy_engine-127m3r0fpe",
)


def describe_agentcore_harness(guardrail_id, guardrail_version, model_id):
    """Returns active Amazon Bedrock AgentCore managed harness metadata."""
    return {
        "harness": "Amazon Bedrock AgentCore PolicyEngine + Guardrail Runtime",
        "policy_engine_id": AGENTCORE_POLICY_ENGINE_ID,
        "policy_engine_arn": AGENTCORE_POLICY_ENGINE_ARN,
        "guardrail_id": guardrail_id,
        "guardrail_version": guardrail_version,
        "foundation_model": model_id,
        "region": os.environ.get("AWS_REGION", "us-east-1"),
    }


def run_agentcore_harness(invoke_fn, patient_id, message, session_id, agent_mode="hardened"):
    """Executes a turn through the AgentCore-compatible managed harness adapter."""
    t0 = time.perf_counter()
    result = invoke_fn(
        patient_id=patient_id,
        message=message,
        session_id=session_id,
        agent_mode=agent_mode,
    )
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    result.setdefault("harness_meta", {
        "policy_engine_id": AGENTCORE_POLICY_ENGINE_ID,
        "mode": agent_mode,
        "harness_overhead_ms": max(0, elapsed_ms - int(result.get("latency_ms", elapsed_ms))),
    })
    return result
