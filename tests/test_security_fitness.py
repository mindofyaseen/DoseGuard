import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from security_fitness_check import check_policy_engine, check_repo_files, check_template, run_fitness_gate


def test_live_repo_passes_security_fitness_gate():
    errors = run_fitness_gate(ROOT)
    assert errors == [], f"Expected zero errors, got: {errors}"


def test_detects_missing_bedrock_guardrail():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("PROMPT_ATTACK", "NONE_ATTACK")
    assert any("SEC-01" in e for e in check_template(broken))


def test_detects_missing_agent_guardrail_config():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("GUARDRAIL_ID:", "DISABLED_GR:")
    assert any("SEC-02" in e for e in check_template(broken))


def test_detects_missing_iam_explicit_deny():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("Effect: Deny", "Effect: Allow")
    assert any("SEC-03" in e for e in check_template(broken))


def test_detects_x86_architecture_regression():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("arm64", "x86_64")
    assert any("SUS-01" in e for e in check_template(broken))


def test_detects_missing_xray_tracing():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("Tracing: Active", "Tracing: PassThrough")
    assert any("OPS-01" in e for e in check_template(broken))


def test_detects_missing_api_throttling():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("ThrottlingRateLimit:", "DisabledLimit:")
    assert any("COST-01" in e for e in check_template(broken))


def test_detects_missing_cloudfront_hsts():
    with open(os.path.join(ROOT, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        broken = f.read().replace("StrictTransportSecurity:", "DisabledHSTS:")
    assert any("SEC-04" in e for e in check_template(broken))


def test_detects_missing_atomic_condition_expression():
    errors = check_policy_engine("DDI_MATRIX = {}; def scan_tainted_note(): pass", "def handler(): pass")
    assert any("SEC-06" in e for e in errors)
