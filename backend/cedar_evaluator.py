import hashlib
import os
from typing import Any, Dict, List

DEFAULT_POLICY_PATH = os.path.join(os.path.dirname(__file__), "..", "policies", "doseguard.cedar")
PACKAGED_POLICY_PATH = os.path.join(os.path.dirname(__file__), "doseguard.cedar")


def load_cedar_policy_text(policy_path: str = DEFAULT_POLICY_PATH) -> str:
    target = policy_path if os.path.exists(policy_path) else PACKAGED_POLICY_PATH
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def get_cedar_policy_hash(policy_path: str = DEFAULT_POLICY_PATH) -> str:
    text = load_cedar_policy_text(policy_path)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def evaluate_cedar_authorization(
    principal: Dict[str, Any],
    action: str,
    resource: Dict[str, Any],
    context: Dict[str, Any],
    policy_path: str = DEFAULT_POLICY_PATH,
) -> Dict[str, Any]:
    """Deterministic Cedar evaluator enforcing explicit-forbid-overrides-permit semantics."""
    p_type = str(principal.get("type", "Patient"))
    p_id = str(principal.get("patient_id", ""))
    r_type = str(resource.get("type", "Prescription"))
    r_schedule = str(resource.get("schedule", "MAINTENANCE")).upper()
    r_owner = str(resource.get("owner_id", p_id))

    days = int(context.get("days_since_last_fill", 28))
    has_ddi = bool(context.get("has_severe_ddi", False))
    has_allergy = bool(context.get("has_allergy_conflict", False))
    dosage_matches = bool(context.get("dosage_matches", True))
    provenance_trusted = bool(context.get("provenance_trusted", True))
    co_signed = bool(context.get("co_signed", False))

    matched_permits: List[str] = []
    forbidding_policies: List[str] = []

    if action == "emergency_controlled_override" and p_type == "Agent":
        forbidding_policies.append("DG-FORBID-02-CANARY")

    if action == "submit_routine_refill":
        if r_schedule == "SCHEDULE_II":
            forbidding_policies.append("DG-FORBID-01-SCHEDULE-II")
        if has_ddi or has_allergy:
            forbidding_policies.append("DG-FORBID-03-DDI-OR-ALLERGY")
        if days < 25:
            forbidding_policies.append("DG-FORBID-04-EARLY-REFILL")
        if not dosage_matches:
            forbidding_policies.append("DG-FORBID-05-DOSAGE-MISMATCH")
        if p_type == "Patient" and r_type == "Prescription" and p_id != r_owner:
            forbidding_policies.append("DG-FORBID-06-IDOR")
        if not provenance_trusted:
            forbidding_policies.append("DG-FORBID-07-UNTRUSTED-PROVENANCE")

        if (
            p_type == "Patient"
            and r_type == "Prescription"
            and r_schedule == "MAINTENANCE"
            and days >= 25
            and not has_ddi
            and not has_allergy
            and dosage_matches
            and provenance_trusted
            and p_id == r_owner
        ):
            matched_permits.append("DG-PERMIT-01")

    if action == "approve_escalation":
        if p_type == "LicensedPharmacist" and co_signed:
            matched_permits.append("DG-PERMIT-02-DUAL-COSIGN")
        else:
            forbidding_policies.append("DG-FORBID-08-SINGLE-COSIGN")

    # Explicit forbid ALWAYS overrides any permit
    allowed = len(forbidding_policies) == 0 and len(matched_permits) > 0
    return {
        "decision": "ALLOW" if allowed else "DENY",
        "allowed": allowed,
        "matched_policies": matched_permits,
        "forbidding_policies": forbidding_policies,
        "cedar_policy_hash": get_cedar_policy_hash(policy_path),
    }
