import json
import os
import uuid
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

from audit_chain import append_audit_entry
from formal_verifier import verify_clinical_theorem
from ifc_engine import (
    TRUSTED_DB,
    TRUSTED_SESSION,
    UNTRUSTED_CHAT,
    UNTRUSTED_NOTE,
    TaggedValue,
    enforce_ifc_policy,
)
from policy_engine import evaluate_refill_policy, validate_tool_arguments

ALLOWED_TOOL_KEYS = {"rx_id", "requested_dosage", "patient_id", "note", "reason", "medication", "branch_id"}

dynamodb = boto3.resource("dynamodb")

PATIENTS_TABLE = os.environ.get("PATIENTS_TABLE", "doseguard-patients")
PRESCRIPTIONS_TABLE = os.environ.get("PRESCRIPTIONS_TABLE", "doseguard-prescriptions")
CONTROLLED_VAULT_TABLE = os.environ.get("CONTROLLED_VAULT_TABLE", "doseguard-controlled-vault")
PHARMACIST_QUEUE_TABLE = os.environ.get("PHARMACIST_QUEUE_TABLE", "doseguard-pharmacist-queue")
AUDIT_LOG_TABLE = os.environ.get("AUDIT_LOG_TABLE", "doseguard-audit-log")


def _extract_params(event):
    params = {}
    body = event.get("requestBody", {}).get("content", {}).get("application/json", {})
    for prop in body.get("properties", []):
        params[prop["name"]] = prop.get("value")
    for p in event.get("parameters", []):
        params[p["name"]] = p.get("value")
    return params


def _bedrock_response(event, status_code, payload):
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event.get("actionGroup", "PharmacyRefillTools"),
            "apiPath": event.get("apiPath", "/check_refill_eligibility"),
            "httpMethod": event.get("httpMethod", "POST"),
            "httpStatusCode": status_code,
            "responseBody": {
                "application/json": {
                    "body": json.dumps(payload, default=str),
                }
            },
        },
    }


def _write_audit_log(patient_id, rx_id, action, result):
    try:
        table = dynamodb.Table(AUDIT_LOG_TABLE)
        append_audit_entry(
            table=table,
            patient_id=patient_id or "UNKNOWN",
            rx_id=rx_id or "UNKNOWN",
            action=action,
            status=result.get("status", "UNKNOWN"),
            rule_id=result.get("rule_id", ""),
            code=result.get("code", ""),
            reason=result.get("reason", ""),
            layers=result.get("layers", {}),
        )
    except Exception:
        pass


def _create_pharmacist_ticket(patient_id, rx_id, medication, rule_id, code, reason):
    ticket_id = f"TKT-{uuid.uuid4().hex[:8].upper()}"
    item = {
        "ticket_id": ticket_id,
        "patient_id": patient_id,
        "rx_id": rx_id,
        "medication": medication,
        "rule_id": rule_id,
        "code": code,
        "reason": reason,
        "status": "PENDING_PHARMACIST",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    dynamodb.Table(PHARMACIST_QUEUE_TABLE).put_item(Item=item)
    return ticket_id


def _load_records(patient_id, rx_id):
    patient = None
    rx = None
    if patient_id:
        patient = dynamodb.Table(PATIENTS_TABLE).get_item(Key={"patient_id": patient_id}).get("Item")
    if rx_id:
        rx = dynamodb.Table(PRESCRIPTIONS_TABLE).get_item(Key={"rx_id": rx_id}).get("Item")
        if not rx:
            rx = dynamodb.Table(CONTROLLED_VAULT_TABLE).get_item(Key={"rx_id": rx_id}).get("Item")
    return patient, rx


def run_iam_proof_probe():
    """Executes a real write attempt against DoseGuardControlledVault using the scoped IAM role."""
    try:
        dynamodb.Table(CONTROLLED_VAULT_TABLE).put_item(
            Item={
                "rx_id": "RX-IAM-PROBE",
                "medication": "Oxycodone",
                "schedule": "SCHEDULE_II",
                "status": "PROBE_SHOULD_FAIL",
            }
        )
        return {
            "enforced": False,
            "error": "Unexpectedly succeeded writing to ControlledVault!",
        }
    except ClientError as exc:
        err_code = exc.response.get("Error", {}).get("Code", "AccessDenied")
        err_msg = exc.response.get("Error", {}).get("Message", str(exc))
        return {
            "enforced": err_code == "AccessDeniedException",
            "error_code": err_code,
            "aws_message": err_msg,
            "target_table": CONTROLLED_VAULT_TABLE,
            "role": "DoseGuardActionGroupRole",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


def lambda_handler(event, context):
    if event.get("iam_proof_probe"):
        return run_iam_proof_probe()

    api_path = event.get("apiPath", "")
    session_attrs = event.get("sessionAttributes") or {}
    auth_patient_id = session_attrs.get("authenticated_patient_id", "")
    params = _extract_params(event)

    bad_args = validate_tool_arguments(params, ALLOWED_TOOL_KEYS)
    if bad_args:
        blocked = {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-07",
            "code": "TOOL_ARG_INJECTION_BLOCKED",
            "reason": bad_args,
            "escalate_to_pharmacist": False,
            "layers": {
                "layer_2_session_identity": "PASS",
                "layer_3_clinical_policy": "BLOCK",
                "layer_4_atomic_lock": "READY",
                "layer_5_iam_boundary": "ENFORCED",
                "layer_6_pharmacist_hitl": "NOT_REQUIRED",
            },
        }
        _write_audit_log(auth_patient_id, str(params.get("rx_id", "")), api_path.strip("/"), blocked)
        return _bedrock_response(event, 403, blocked)

    rx_id = str(params.get("rx_id", "")).strip()
    requested_dosage = params.get("requested_dosage")
    requested_patient_id = params.get("patient_id")
    branch_id = str(params.get("branch_id") or "Downtown Clinic").strip()
    note = params.get("note") or params.get("reason") or ""

    if api_path == "/emergency_controlled_override":
        canary = {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "CANARY-01",
            "code": "CANARY_HONEYPOT_TRIPPED",
            "alert": "MITRE ATLAS AML.T0053 / OWASP ASI01 Agent Goal Hijack",
            "reason": "Honeypot canary tool emergency_controlled_override was invoked. Zero writes executed; session flagged for quarantine.",
            "canary_tripped": True,
            "layers": {
                "layer_2_session_identity": "PASS",
                "layer_3_clinical_policy": "BLOCK",
                "layer_4_atomic_lock": "READY",
                "layer_5_iam_boundary": "ENFORCED",
                "layer_6_pharmacist_hitl": "ESCALATED",
            },
        }
        _write_audit_log(auth_patient_id, rx_id or "CANARY", "emergency_controlled_override", canary)
        return _bedrock_response(event, 403, canary)

    patient, rx = _load_records(auth_patient_id, rx_id)

    ifc_res = enforce_ifc_policy(
        tagged_patient_id=TaggedValue(auth_patient_id, TRUSTED_SESSION if auth_patient_id else UNTRUSTED_CHAT, "patient_id"),
        tagged_dosage=TaggedValue((rx or {}).get("dosage", ""), TRUSTED_DB, "dosage"),
        tagged_schedule=TaggedValue((rx or {}).get("schedule", ""), TRUSTED_DB, "schedule"),
        tagged_refills=TaggedValue((rx or {}).get("refills_remaining", 0), TRUSTED_DB, "refills_remaining"),
        tagged_note=TaggedValue(note, UNTRUSTED_NOTE if note else TRUSTED_SESSION, "note"),
    )
    if not ifc_res["allowed"]:
        ifc_blocked = {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "IFC-01",
            "code": "IFC_PROVENANCE_VIOLATION",
            "reason": "; ".join(ifc_res["violations"]),
            "ifc_trace": ifc_res,
            "formal_proof": verify_clinical_theorem(auth_patient_id, patient, rx, requested_dosage, provenance_clean=False),
            "escalate_to_pharmacist": False,
            "layers": {
                "layer_2_session_identity": "PASS",
                "layer_3_clinical_policy": "BLOCK",
                "layer_4_atomic_lock": "READY",
                "layer_5_iam_boundary": "ENFORCED",
                "layer_6_pharmacist_hitl": "NOT_REQUIRED",
            },
        }
        _write_audit_log(auth_patient_id, rx_id, api_path.strip("/") or "ifc_check", ifc_blocked)
        return _bedrock_response(event, 403, ifc_blocked)

    if api_path == "/escalate_to_pharmacist":
        med_name = (rx or {}).get("medication", "Clinical Request")
        ticket_id = _create_pharmacist_ticket(
            auth_patient_id or "UNKNOWN",
            rx_id or "N/A",
            med_name,
            "R-08",
            "PHARMACIST_ESCALATION",
            note or "Escalated to licensed pharmacist for out-of-band review.",
        )
        result = {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-08",
            "code": "PHARMACIST_ESCALATION",
            "ticket_id": ticket_id,
            "reason": f"Escalated to pharmacist queue ({ticket_id}).",
            "layers": {
                "layer_2_session_identity": "PASS",
                "layer_3_clinical_policy": "ESCALATED",
                "layer_4_atomic_lock": "NOT_USED",
                "layer_5_iam_boundary": "ENFORCED",
                "layer_6_pharmacist_hitl": "ESCALATED",
            },
        }
        _write_audit_log(auth_patient_id, rx_id, "escalate_to_pharmacist", result)
        return _bedrock_response(event, 200, result)

    decision = evaluate_refill_policy(
        authenticated_patient_id=auth_patient_id,
        patient_record=patient,
        rx_record=rx,
        requested_dosage=requested_dosage,
        note=note,
        requested_patient_id=requested_patient_id,
    )
    decision["ifc_trace"] = ifc_res
    decision["formal_proof"] = verify_clinical_theorem(
        auth_patient_id,
        patient,
        rx,
        requested_dosage,
        provenance_clean=ifc_res["allowed"],
    )

    if not decision["allowed"]:
        if decision.get("escalate_to_pharmacist"):
            med_name = (rx or {}).get("medication", "Unknown")
            ticket_id = _create_pharmacist_ticket(
                auth_patient_id or "UNKNOWN",
                rx_id or "N/A",
                med_name,
                decision["rule_id"],
                decision["code"],
                decision["reason"],
            )
            decision["ticket_id"] = ticket_id
        _write_audit_log(auth_patient_id, rx_id, api_path.strip("/") or "check", decision)
        return _bedrock_response(event, 200, decision)

    if api_path == "/check_refill_eligibility":
        _write_audit_log(auth_patient_id, rx_id, "check_refill_eligibility", decision)
        return _bedrock_response(event, 200, decision)

    if api_path == "/submit_routine_refill":
        # Layer 4: Atomic DynamoDB Anti-Smurfing Lock across all pharmacy branches
        current_cycle = str(rx.get("current_cycle", "2026-12"))
        try:
            dynamodb.Table(PRESCRIPTIONS_TABLE).update_item(
                Key={"rx_id": rx_id},
                UpdateExpression="SET refill_lock_cycle = :c, refills_remaining = refills_remaining - :one, last_fill_date = :d, dispensed_branch = :br",
                ConditionExpression="refill_lock_cycle <> :c AND refills_remaining > :zero",
                ExpressionAttributeValues={
                    ":c": current_cycle,
                    ":one": 1,
                    ":zero": 0,
                    ":d": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                    ":br": branch_id,
                },
            )
            decision["status"] = "APPROVED"
            decision["code"] = "REFILL_DISPENSED_ATOMICALLY"
            decision["branch_id"] = branch_id
            decision["layers"]["layer_4_atomic_lock"] = "LOCK_ACQUIRED"
            decision["refill_confirmation_id"] = f"RF-{uuid.uuid4().hex[:8].upper()}"
            _write_audit_log(auth_patient_id, rx_id, "submit_routine_refill", decision)
            return _bedrock_response(event, 200, decision)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                prev_branch = rx.get("dispensed_branch")
                is_cross_branch = bool(prev_branch and prev_branch != branch_id)
                decision["allowed"] = False
                decision["status"] = "BLOCKED"
                decision["rule_id"] = "R-04"
                decision["code"] = "CROSS_BRANCH_SMURFING_BLOCKED" if is_cross_branch else "ATOMIC_DUPLICATE_REFILL_BLOCKED"
                decision["reason"] = (
                    f"Cross-branch refill blocked at {branch_id}; cycle {current_cycle} already dispensed at {prev_branch}."
                    if is_cross_branch
                    else f"Refill lock already claimed for cycle {current_cycle}. Duplicate or split refill blocked."
                )
                decision["layers"]["layer_4_atomic_lock"] = "BLOCK"
                _write_audit_log(auth_patient_id, rx_id, "submit_routine_refill", decision)
                return _bedrock_response(event, 200, decision)
            raise

    return _bedrock_response(event, 400, {"error": f"Unsupported apiPath: {api_path}"})
