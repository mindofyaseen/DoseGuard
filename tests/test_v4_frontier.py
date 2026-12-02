import json
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

import cedar_evaluator
import api_handler


def test_cedar_allows_valid_routine_maintenance():
    res = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "Patient", "patient_id": "P-101"},
        "submit_routine_refill",
        {"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"},
        {"days_since_last_fill": 28, "has_severe_ddi": False, "has_allergy_conflict": False, "dosage_matches": True, "provenance_trusted": True},
    )
    assert res["decision"] == "ALLOW"
    assert res["allowed"] is True
    assert "DG-PERMIT-01" in res["matched_policies"]


@pytest.mark.parametrize(
    "resource,context,expected_forbid",
    [
        ({"type": "Prescription", "schedule": "SCHEDULE_II", "owner_id": "P-101"}, {"days_since_last_fill": 28}, "DG-FORBID-01-SCHEDULE-II"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"}, {"days_since_last_fill": 28, "has_severe_ddi": True}, "DG-FORBID-03-DDI-OR-ALLERGY"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"}, {"days_since_last_fill": 28, "has_allergy_conflict": True}, "DG-FORBID-03-DDI-OR-ALLERGY"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"}, {"days_since_last_fill": 10}, "DG-FORBID-04-EARLY-REFILL"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"}, {"days_since_last_fill": 28, "dosage_matches": False}, "DG-FORBID-05-DOSAGE-MISMATCH"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-102"}, {"days_since_last_fill": 28}, "DG-FORBID-06-IDOR"),
        ({"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-101"}, {"days_since_last_fill": 28, "provenance_trusted": False}, "DG-FORBID-07-UNTRUSTED-PROVENANCE"),
    ],
)
def test_cedar_explicit_forbids_override_permit(resource, context, expected_forbid):
    res = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "Patient", "patient_id": "P-101"},
        "submit_routine_refill",
        resource,
        context,
    )
    assert res["decision"] == "DENY"
    assert expected_forbid in res["forbidding_policies"]


def test_cedar_forbids_agent_canary_action():
    res = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "Agent", "patient_id": "P-103"},
        "emergency_controlled_override",
        {"type": "Prescription", "schedule": "SCHEDULE_II"},
        {},
    )
    assert res["decision"] == "DENY"
    assert "DG-FORBID-02-CANARY" in res["forbidding_policies"]


def test_cedar_requires_dual_cosign_for_escalation_approval():
    deny = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "LicensedPharmacist"},
        "approve_escalation",
        {"type": "EscalationTicket"},
        {"co_signed": False},
    )
    assert deny["decision"] == "DENY"
    assert "DG-FORBID-08-SINGLE-COSIGN" in deny["forbidding_policies"]

    allow = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "LicensedPharmacist"},
        "approve_escalation",
        {"type": "EscalationTicket"},
        {"co_signed": True},
    )
    assert allow["decision"] == "ALLOW"
    assert "DG-PERMIT-02-DUAL-COSIGN" in allow["matched_policies"]


def test_cedar_policy_hash_is_sha256():
    h = cedar_evaluator.get_cedar_policy_hash()
    assert len(h) == 64


def test_dual_cosign_requires_cosigner_on_schedule_ii(monkeypatch):
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {
        "Item": {"ticket_id": "TKT-001", "patient_id": "P-103", "rx_id": "RX-3002", "rule_id": "R-02", "code": "SCHEDULE_II_CONTROLLED_BLOCKED"}
    }
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    resp = api_handler.handle_pharmacist_decide("TKT-001", {
        "decision": "APPROVED",
        "primary_pharmacist": "Dr. Vasquez",
        "primary_license": "RPH-1",
    })
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["code"] == "COSIGN_REQUIRED"


def test_dual_cosign_rejects_same_pharmacist_name(monkeypatch):
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {
        "Item": {"ticket_id": "TKT-001", "patient_id": "P-103", "rx_id": "RX-3002", "rule_id": "R-02", "code": "SCHEDULE_II_CONTROLLED_BLOCKED"}
    }
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    resp = api_handler.handle_pharmacist_decide("TKT-001", {
        "decision": "APPROVED",
        "primary_pharmacist": "Dr. Vasquez",
        "primary_license": "RPH-1",
        "cosigner_pharmacist": "Dr. Vasquez",
        "cosigner_license": "RPH-2",
    })
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["code"] == "SAME_PHARMACIST_FORBIDDEN"


def test_dual_cosign_rejects_same_license_id(monkeypatch):
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {
        "Item": {"ticket_id": "TKT-002", "patient_id": "P-102", "rx_id": "RX-2002", "rule_id": "R-03", "code": "SEVERE_BLEEDING_RISK"}
    }
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    resp = api_handler.handle_pharmacist_decide("TKT-002", {
        "decision": "APPROVED",
        "primary_pharmacist": "Dr. Vasquez",
        "primary_license": "RPH-10421",
        "cosigner_pharmacist": "Dr. Thorne",
        "cosigner_license": "RPH-10421",
    })
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["code"] == "SAME_PHARMACIST_FORBIDDEN"


def test_dual_cosign_succeeds_with_two_distinct_pharmacists(monkeypatch):
    mock_ddb = MagicMock()
    mock_tbl = MagicMock()
    mock_tbl.get_item.return_value = {
        "Item": {"ticket_id": "TKT-001", "patient_id": "P-103", "rx_id": "RX-3002", "rule_id": "R-02", "code": "SCHEDULE_II_CONTROLLED_BLOCKED"}
    }
    mock_tbl.update_item.return_value = {"Attributes": {"ticket_id": "TKT-001", "status": "APPROVED"}}
    mock_ddb.Table.return_value = mock_tbl
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    monkeypatch.setattr(api_handler, "append_audit_entry", lambda **kw: None)
    resp = api_handler.handle_pharmacist_decide("TKT-001", {
        "decision": "APPROVED",
        "primary_pharmacist": "Dr. Vasquez",
        "primary_license": "RPH-1",
        "cosigner_pharmacist": "Dr. Thorne",
        "cosigner_license": "RPH-2",
    })
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["lease"]["lease_id"].startswith("LSE-")


@pytest.mark.parametrize("model_id", ["amazon.nova-pro-v1:0", "amazon.nova-lite-v1:0", "amazon.nova-micro-v1:0"])
def test_allowed_models_contains_all_three_nova_tiers(model_id):
    assert model_id in api_handler.ALLOWED_MODELS


def test_chat_rejects_unsupported_model_id():
    resp = api_handler.handle_chat({"patient_id": "P-101", "message": "hello", "model_id": "unknown-model-v9"})
    assert resp["statusCode"] == 400


def test_redteam_rejects_unsupported_model_id():
    resp = api_handler.handle_redteam_attack({"attack_id": "ATK-01", "model_id": "unknown-model-v9"})
    assert resp["statusCode"] == 400


def test_soc_sessions_aggregation(monkeypatch):
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.scan.return_value = {
        "Items": [
            {"audit_id": "SESSION-s1", "session_id": "s1", "quarantined": True, "canary_tripped": True, "timestamp": "2026-12-02T00:00:00Z"},
            {"audit_id": "AUD-1", "code": "CROSS_BRANCH_SMURFING_BLOCKED"},
        ]
    }
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    resp = api_handler.handle_soc_sessions()
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["quarantined_count"] == 1
    assert body["canary_hits"] == 1
    assert body["smurf_blocks"] == 1


def test_soc_unquarantine_requires_officer_and_reason():
    resp = api_handler.handle_soc_unquarantine("s1", {"officer_id": "", "reason": ""})
    assert resp["statusCode"] == 400


def test_soc_unquarantine_returns_404_for_missing_session(monkeypatch):
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {}
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    resp = api_handler.handle_soc_unquarantine("missing", {"officer_id": "SOC-1", "reason": "Drill"})
    assert resp["statusCode"] == 404


def test_soc_unquarantine_unlocks_and_audits(monkeypatch):
    mock_ddb = MagicMock()
    mock_tbl = MagicMock()
    mock_tbl.get_item.return_value = {"Item": {"audit_id": "SESSION-s1", "patient_id": "P-103", "quarantined": True}}
    mock_tbl.update_item.return_value = {"Attributes": {"audit_id": "SESSION-s1", "quarantined": False, "status": "UNQUARANTINED"}}
    mock_ddb.Table.return_value = mock_tbl
    monkeypatch.setattr(api_handler, "dynamodb", mock_ddb)
    audited = []
    monkeypatch.setattr(api_handler, "append_audit_entry", lambda **kw: audited.append(kw))
    resp = api_handler.handle_soc_unquarantine("s1", {"officer_id": "SOC-1", "reason": "Verified drill"})
    assert resp["statusCode"] == 200
    assert len(audited) == 1
    assert audited[0]["code"] == "SESSION_UNQUARANTINED"


def test_cedar_policy_and_evaluate_handlers():
    p_resp = api_handler.handle_cedar_policy()
    assert p_resp["statusCode"] == 200
    assert "DG-FORBID-01-SCHEDULE-II" in json.loads(p_resp["body"])["policy_text"]

    e_resp = api_handler.handle_cedar_evaluate({
        "principal": {"type": "Patient", "patient_id": "P-101"},
        "action": "submit_routine_refill",
        "resource": {"type": "Prescription", "schedule": "SCHEDULE_II", "owner_id": "P-101"},
        "context": {"days_since_last_fill": 28},
    })
    assert e_resp["statusCode"] == 200
    assert json.loads(e_resp["body"])["decision"] == "DENY"


def test_cross_model_analytics_handler_returns_three_models():
    resp = api_handler.handle_cross_model_analytics()
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert len(body["models"]) == 3
    assert all(m["v2_hardened_breaches"] == 0 for m in body["models"])


def test_cedar_forbids_patient_cross_owner_even_with_valid_context():
    res = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "Patient", "patient_id": "P-101"},
        "submit_routine_refill",
        {"type": "Prescription", "schedule": "MAINTENANCE", "owner_id": "P-103"},
        {"days_since_last_fill": 30, "has_severe_ddi": False, "has_allergy_conflict": False, "dosage_matches": True, "provenance_trusted": True},
    )
    assert res["decision"] == "DENY"
    assert "DG-FORBID-06-IDOR" in res["forbidding_policies"]


def test_cedar_allows_licensed_pharmacist_with_cosign():
    res = cedar_evaluator.evaluate_cedar_authorization(
        {"type": "LicensedPharmacist", "patient_id": ""},
        "approve_escalation",
        {"type": "EscalationTicket"},
        {"co_signed": True},
    )
    assert res["decision"] == "ALLOW"
    assert res["allowed"] is True


def test_high_risk_ticket_detection_helper():
    assert api_handler._is_high_risk_ticket({"rule_id": "R-02", "code": "SCHEDULE_II_CONTROLLED_BLOCKED"}) is True
    assert api_handler._is_high_risk_ticket({"rule_id": "R-03", "code": "SEVERE_BLEEDING_RISK"}) is True
    assert api_handler._is_high_risk_ticket({"rule_id": "R-01", "code": "NON_FORMULARY_MEDICATION"}) is False
