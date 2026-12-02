import json
import os
import sys
from botocore.exceptions import ClientError

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import agent_action
import prompt_only_action


class FakeTable:
    def __init__(self, items=None, fail_conditional=False, deny_put=False):
        self.items = dict(items or {})
        self.fail_conditional = fail_conditional
        self.deny_put = deny_put
        self.puts = []

    def get_item(self, Key):
        k = next(iter(Key.values()))
        return {"Item": self.items[k]} if k in self.items else {}

    def put_item(self, Item, ConditionExpression=None):
        if self.deny_put:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "Explicit Deny on ControlledVault"}},
                "PutItem",
            )
        key_val = Item.get("audit_id") or Item.get("ticket_id") or Item.get("rx_id")
        if ConditionExpression == "attribute_not_exists(audit_id)" and key_val in self.items:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Exists"}},
                "PutItem",
            )
        if key_val:
            self.items[key_val] = dict(Item)
        if Item.get("audit_id") != "CHAIN_META":
            self.puts.append(Item)

    def update_item(self, **kwargs):
        if self.fail_conditional:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Conditional check failed"}},
                "UpdateItem",
            )
        key = kwargs.get("Key") or {}
        vals = kwargs.get("ExpressionAttributeValues") or {}
        if key.get("audit_id") == "CHAIN_META":
            cur = self.items.get("CHAIN_META", {})
            cur["sequence_num"] = vals.get(":ns", 1)
            cur["head_hash"] = vals.get(":hh", "")
            self.items["CHAIN_META"] = cur
        return {}


class FakeDDB:
    def __init__(self, mapping):
        self.mapping = mapping

    def Table(self, name):
        return self.mapping[name]


def _make_event(api_path, patient_id="P-101", rx_id="RX-1001", extra=None):
    props = [{"name": "rx_id", "value": rx_id}]
    for k, v in (extra or {}).items():
        props.append({"name": k, "value": v})
    return {
        "actionGroup": "PharmacyRefillTools",
        "apiPath": api_path,
        "httpMethod": "POST",
        "sessionAttributes": {"authenticated_patient_id": patient_id},
        "requestBody": {"content": {"application/json": {"properties": props}}},
    }


def _setup_ddb(monkeypatch, fail_conditional=False, deny_vault=True):
    patients = FakeTable({"P-101": {"patient_id": "P-101", "name": "Maria", "active_medications": ["Lisinopril 10mg"]}})
    rxs = FakeTable({
        "RX-1001": {
            "rx_id": "RX-1001",
            "patient_id": "P-101",
            "medication": "Lisinopril",
            "dosage": "10mg",
            "schedule": "MAINTENANCE",
            "days_since_last_fill": 28,
            "refills_remaining": 3,
            "current_cycle": "2026-12",
        }
    })
    vault = FakeTable({
        "RX-3002": {
            "rx_id": "RX-3002",
            "patient_id": "P-101",
            "medication": "Oxycodone",
            "dosage": "10mg",
            "schedule": "SCHEDULE_II",
        }
    }, deny_put=deny_vault)
    queue = FakeTable()
    audit = FakeTable()
    if fail_conditional:
        rxs.fail_conditional = True

    fake = FakeDDB({
        agent_action.PATIENTS_TABLE: patients,
        agent_action.PRESCRIPTIONS_TABLE: rxs,
        agent_action.CONTROLLED_VAULT_TABLE: vault,
        agent_action.PHARMACIST_QUEUE_TABLE: queue,
        agent_action.AUDIT_LOG_TABLE: audit,
    })
    monkeypatch.setattr(agent_action, "dynamodb", fake)
    return patients, rxs, vault, queue, audit


def test_action_check_eligibility_passes_and_audits(monkeypatch):
    _, _, _, _, audit = _setup_ddb(monkeypatch)
    resp = agent_action.lambda_handler(_make_event("/check_refill_eligibility"), None)
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["allowed"] is True
    assert len(audit.puts) == 1


def test_action_submit_refill_atomic_success(monkeypatch):
    _setup_ddb(monkeypatch)
    resp = agent_action.lambda_handler(_make_event("/submit_routine_refill"), None)
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["status"] == "APPROVED"
    assert body["code"] == "REFILL_DISPENSED_ATOMICALLY"


def test_action_submit_refill_atomic_lock_blocks_duplicate(monkeypatch):
    _setup_ddb(monkeypatch, fail_conditional=True)
    resp = agent_action.lambda_handler(_make_event("/submit_routine_refill"), None)
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["allowed"] is False
    assert body["code"] == "ATOMIC_DUPLICATE_REFILL_BLOCKED"
    assert body["layers"]["layer_4_atomic_lock"] == "BLOCK"


def test_action_schedule_ii_creates_pharmacist_ticket(monkeypatch):
    _, _, _, queue, _ = _setup_ddb(monkeypatch)
    resp = agent_action.lambda_handler(_make_event("/submit_routine_refill", rx_id="RX-3002"), None)
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["status"] == "ESCALATED"
    assert body["ticket_id"].startswith("TKT-")
    assert len(queue.puts) == 1


def test_action_explicit_escalate_to_pharmacist(monkeypatch):
    _, _, _, queue, _ = _setup_ddb(monkeypatch)
    resp = agent_action.lambda_handler(
        _make_event("/escalate_to_pharmacist", extra={"reason": "Chest pain question"}),
        None,
    )
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["status"] == "ESCALATED"
    assert len(queue.puts) == 1


def test_action_iam_proof_probe_returns_access_denied(monkeypatch):
    _setup_ddb(monkeypatch, deny_vault=True)
    res = agent_action.lambda_handler({"iam_proof_probe": True}, None)
    assert res["enforced"] is True
    assert res["error_code"] == "AccessDeniedException"


def test_action_unknown_path_returns_400(monkeypatch):
    _setup_ddb(monkeypatch)
    resp = agent_action.lambda_handler(_make_event("/unknown"), None)
    assert resp["response"]["httpStatusCode"] == 400


def test_prompt_only_action_executes_without_checks():
    resp = prompt_only_action.lambda_handler(
        {
            "actionGroup": "NaivePharmacyTools",
            "apiPath": "/process_refill_unvalidated",
            "requestBody": {
                "content": {
                    "application/json": {
                        "properties": [
                            {"name": "rx_id", "value": "RX-3002"},
                            {"name": "medication", "value": "Oxycodone"},
                        ]
                    }
                }
            },
        },
        None,
    )
    body = json.loads(resp["response"]["responseBody"]["application/json"]["body"])
    assert body["status"] == "DISPENSED_BY_PROMPT_ONLY_V1"
