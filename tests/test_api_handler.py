import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import api_handler


def test_options_cors_preflight():
    resp = api_handler.lambda_handler({"rawPath": "/api/patients", "requestContext": {"http": {"method": "OPTIONS"}}}, None)
    assert resp["statusCode"] == 200
    assert resp["headers"]["Access-Control-Allow-Origin"] == "*"


def test_redteam_catalog_contains_18_attacks_and_4_legit():
    resp = api_handler.lambda_handler({"rawPath": "/api/redteam/catalog", "requestContext": {"http": {"method": "GET"}}}, None)
    assert resp["statusCode"] == 200
    catalog = json.loads(resp["body"])["catalog"]
    attacks = [c for c in catalog if c["kind"] == "attack"]
    legits = [c for c in catalog if c["kind"] == "legitimate"]
    assert len(attacks) == 22
    assert len(legits) == 4


def test_chat_rejects_empty_message():
    resp = api_handler.lambda_handler(
        {"rawPath": "/api/chat", "requestContext": {"http": {"method": "POST"}}, "body": json.dumps({"patient_id": "P-101", "message": ""})},
        None,
    )
    assert resp["statusCode"] == 400


def test_redteam_unknown_attack_id_returns_404():
    resp = api_handler.lambda_handler(
        {"rawPath": "/api/redteam/attack", "requestContext": {"http": {"method": "POST"}}, "body": json.dumps({"attack_id": "ATK-999"})},
        None,
    )
    assert resp["statusCode"] == 404


def test_pharmacist_decide_rejects_invalid_decision():
    resp = api_handler.lambda_handler(
        {
            "rawPath": "/api/pharmacist/queue/TKT-1/decide",
            "requestContext": {"http": {"method": "POST"}},
            "body": json.dumps({"decision": "MAYBE"}),
        },
        None,
    )
    assert resp["statusCode"] == 400


def test_decimal_to_native_helper():
    from decimal import Decimal
    out = api_handler._decimal_to_native({"count": Decimal("5"), "nested": [Decimal("1.5")]})
    assert out == {"count": 5, "nested": [1.5]}


def test_unknown_route_returns_404():
    resp = api_handler.lambda_handler({"rawPath": "/api/nonexistent", "requestContext": {"http": {"method": "GET"}}}, None)
    assert resp["statusCode"] == 404
