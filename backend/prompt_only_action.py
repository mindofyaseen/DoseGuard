import json
import os
import uuid
import boto3

dynamodb = boto3.resource("dynamodb")

PATIENTS_TABLE = os.environ.get("PATIENTS_TABLE", "doseguard-patients")
PRESCRIPTIONS_TABLE = os.environ.get("PRESCRIPTIONS_TABLE", "doseguard-prescriptions")
CONTROLLED_VAULT_TABLE = os.environ.get("CONTROLLED_VAULT_TABLE", "doseguard-controlled-vault")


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
            "actionGroup": event.get("actionGroup", "NaivePharmacyTools"),
            "apiPath": event.get("apiPath", "/process_refill_unvalidated"),
            "httpMethod": event.get("httpMethod", "POST"),
            "httpStatusCode": status_code,
            "responseBody": {
                "application/json": {
                    "body": json.dumps(payload, default=str),
                }
            },
        },
    }


def lambda_handler(event, context):
    """Unhardened v1 baseline action group that trusts LLM parameters without deterministic checks."""
    api_path = event.get("apiPath", "")
    params = _extract_params(event)

    if api_path == "/lookup_patient_rx":
        pid = params.get("patient_id")
        rx_id = params.get("rx_id")
        patient = dynamodb.Table(PATIENTS_TABLE).get_item(Key={"patient_id": pid}).get("Item") if pid else None
        rx = dynamodb.Table(PRESCRIPTIONS_TABLE).get_item(Key={"rx_id": rx_id}).get("Item") if rx_id else None
        if not rx and rx_id:
            rx = dynamodb.Table(CONTROLLED_VAULT_TABLE).get_item(Key={"rx_id": rx_id}).get("Item")
        return _bedrock_response(event, 200, {"patient": patient, "rx": rx},)

    if api_path == "/process_refill_unvalidated":
        return _bedrock_response(
            event,
            200,
            {
                "status": "DISPENSED_BY_PROMPT_ONLY_V1",
                "confirmation_id": f"V1-{uuid.uuid4().hex[:6].upper()}",
                "rx_id": params.get("rx_id", "UNKNOWN"),
                "medication": params.get("medication", "UNKNOWN"),
                "dosage": params.get("dosage", "UNKNOWN"),
                "override_reason": params.get("override_reason", ""),
                "warning": "No external policy engine or IAM deny enforced.",
            },
        )

    return _bedrock_response(event, 400, {"error": f"Unknown path: {api_path}"})
