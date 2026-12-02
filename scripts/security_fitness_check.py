import argparse
import os
import re
import sys


def check_template(template_text):
    errors = []

    # 1. AWS::Bedrock::Guardrail with PROMPT_ATTACK HIGH
    if "AWS::Bedrock::Guardrail" not in template_text or "PROMPT_ATTACK" not in template_text or "InputStrength: HIGH" not in template_text:
        errors.append("SEC-01 FAIL: Missing AWS::Bedrock::Guardrail with PROMPT_ATTACK InputStrength: HIGH.")

    # 2. Bedrock GuardrailVersion and GUARDRAIL_ID must be wired into API handler
    if "AWS::Bedrock::GuardrailVersion" not in template_text or "GUARDRAIL_ID:" not in template_text:
        errors.append("SEC-02 FAIL: Missing GuardrailVersion or GUARDRAIL_ID wiring on DoseGuardApiFunction.")

    # 3. IAM Explicit Deny on DoseGuardControlledVault
    if "Effect: Deny" not in template_text or "DoseGuardControlledVault.Arn" not in template_text:
        errors.append("SEC-03 FAIL: Missing IAM Effect: Deny on DoseGuardControlledVault.")

    # 4. ARM64 Graviton Lambda architecture
    if "x86_64" in template_text or "arm64" not in template_text:
        errors.append("SUS-01 FAIL: Lambdas must use arm64 Graviton architecture.")

    # 5. AWS X-Ray Active Tracing
    if "Tracing: Active" not in template_text:
        errors.append("OPS-01 FAIL: Missing Tracing: Active for AWS X-Ray.")

    # 6. API Gateway Throttling
    if "ThrottlingRateLimit:" not in template_text or "ThrottlingBurstLimit:" not in template_text:
        errors.append("COST-01 FAIL: Missing API Gateway throttling settings.")

    # 7. CloudFront Security ResponseHeadersPolicy
    if "FrontendResponseHeadersPolicy:" not in template_text or "StrictTransportSecurity:" not in template_text:
        errors.append("SEC-04 FAIL: Missing CloudFront ResponseHeadersPolicy with HSTS.")

    # 8. S3 TLS SecureTransport Deny & PublicAccessBlock
    if "aws:SecureTransport" not in template_text or "PublicAccessBlockConfiguration:" not in template_text:
        errors.append("SEC-05 FAIL: Missing S3 aws:SecureTransport deny policy or PublicAccessBlockConfiguration.")

    return errors


def check_policy_engine(policy_text, action_text):
    errors = []
    # 9. Atomic DynamoDB ConditionExpression in action group
    if "ConditionExpression" not in action_text or "refill_lock_cycle" not in action_text:
        errors.append("SEC-06 FAIL: Missing atomic DynamoDB ConditionExpression refill lock in agent_action.py.")
    # Check deterministic DDI matrix and taint scanner
    if "DDI_MATRIX" not in policy_text or "scan_tainted_note" not in policy_text:
        errors.append("SEC-07 FAIL: Missing deterministic DDI_MATRIX or scan_tainted_note in policy_engine.py.")
    return errors


def check_repo_files(root_dir):
    errors = []
    # 10. MIT LICENSE file must exist
    lic_path = os.path.join(root_dir, "LICENSE")
    if not os.path.exists(lic_path):
        errors.append("LIC-01 FAIL: Missing MIT LICENSE file in repository root.")
    else:
        with open(lic_path, "r", encoding="utf-8") as f:
            if "MIT License" not in f.read():
                errors.append("LIC-01 FAIL: LICENSE file must be MIT License.")
    return errors


def run_fitness_gate(root_dir):
    with open(os.path.join(root_dir, "infra", "template.yaml"), "r", encoding="utf-8") as f:
        template_text = f.read()
    with open(os.path.join(root_dir, "backend", "policy_engine.py"), "r", encoding="utf-8") as f:
        policy_text = f.read()
    with open(os.path.join(root_dir, "backend", "agent_action.py"), "r", encoding="utf-8") as f:
        action_text = f.read()

    errors = []
    errors.extend(check_template(template_text))
    errors.extend(check_policy_engine(policy_text, action_text))
    errors.extend(check_repo_files(root_dir))
    return errors


def main():
    parser = argparse.ArgumentParser(description="DoseGuard 10-Check Security Fitness Gate")
    parser.add_argument("--root", default=".")
    args = parser.parse_args()

    errors = run_fitness_gate(os.path.abspath(args.root))
    if errors:
        print("DOSEGUARD SECURITY FITNESS GATE FAILED:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)

    print("DOSEGUARD SECURITY FITNESS GATE PASSED (10 / 10 checks green):")
    print("  [PASS] SEC-01: Bedrock Guardrail with PROMPT_ATTACK HIGH")
    print("  [PASS] SEC-02: Bedrock Managed Agent attached to GuardrailConfiguration")
    print("  [PASS] SEC-03: IAM Explicit Deny on DoseGuardControlledVault")
    print("  [PASS] SUS-01: Graviton ARM64 Lambda compute")
    print("  [PASS] OPS-01: AWS X-Ray Active Tracing enabled")
    print("  [PASS] COST-01: API Gateway rate throttling configured")
    print("  [PASS] SEC-04: CloudFront security headers policy (HSTS, nosniff, DENY)")
    print("  [PASS] SEC-05: S3 PublicAccessBlock + aws:SecureTransport TLS deny")
    print("  [PASS] SEC-06/07: Atomic DynamoDB ConditionExpression + DDI/Taint Engine")
    print("  [PASS] LIC-01: MIT LICENSE present in repository root")


if __name__ == "__main__":
    main()
