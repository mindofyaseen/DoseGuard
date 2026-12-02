import hashlib
import hmac
import os
import uuid
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError

LEASE_SECRET = os.environ.get("DOSEGUARD_LEASE_SECRET", "doseguard-ephemeral-hmac-key-v3")
LEASE_TTL_MINUTES = 15


def sign_lease(lease_id: str, ticket_id: str, patient_id: str, rx_id: str, expires_at: str) -> str:
    material = f"{lease_id}|{ticket_id}|{patient_id}|{rx_id}|{expires_at}".encode("utf-8")
    return hmac.new(LEASE_SECRET.encode("utf-8"), material, hashlib.sha256).hexdigest()


def issue_approval_lease(table, ticket_id: str, patient_id: str, rx_id: str, pharmacist_name: str):
    """Issues a 15-minute single-use HMAC-signed pharmacist approval lease."""
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=LEASE_TTL_MINUTES)
    lease_id = f"LSE-{uuid.uuid4().hex[:8].upper()}"
    expires_iso = expires.isoformat()
    sig = sign_lease(lease_id, ticket_id, patient_id, rx_id, expires_iso)

    item = {
        "ticket_id": f"LEASE-{lease_id}",
        "lease_id": lease_id,
        "source_ticket_id": ticket_id,
        "patient_id": patient_id,
        "rx_id": rx_id,
        "pharmacist_name": pharmacist_name,
        "issued_at": now.isoformat(),
        "expires_at": expires_iso,
        "hmac_signature": sig,
        "consumed": False,
        "status": "ACTIVE_LEASE",
    }
    table.put_item(Item=item)
    return item


def verify_and_redeem_lease(table, lease_id: str):
    """Verifies HMAC signature and TTL, then atomically consumes the single-use lease."""
    key = {"ticket_id": f"LEASE-{lease_id}"}
    item = table.get_item(Key=key).get("Item")
    if not item:
        return {"redeemed": False, "code": "LEASE_NOT_FOUND", "reason": f"Lease {lease_id} does not exist."}

    expected_sig = sign_lease(
        item["lease_id"],
        item["source_ticket_id"],
        item["patient_id"],
        item["rx_id"],
        item["expires_at"],
    )
    if not hmac.compare_digest(expected_sig, str(item.get("hmac_signature", ""))):
        return {"redeemed": False, "code": "LEASE_INVALID_SIGNATURE", "reason": "HMAC signature verification failed."}

    now = datetime.now(timezone.utc)
    exp = datetime.fromisoformat(item["expires_at"])
    if now > exp:
        return {"redeemed": False, "code": "LEASE_EXPIRED", "reason": "15-minute approval lease has expired."}

    if item.get("consumed"):
        return {"redeemed": False, "code": "LEASE_ALREADY_CONSUMED", "reason": "Single-use lease was already redeemed; replay blocked."}

    try:
        updated = table.update_item(
            Key=key,
            UpdateExpression="SET #co = :t, redeemed_at = :ra, #st = :st",
            ConditionExpression="#co = :f",
            ExpressionAttributeNames={"#st": "status", "#co": "consumed"},
            ExpressionAttributeValues={":t": True, ":f": False, ":ra": now.isoformat(), ":st": "CONSUMED"},
            ReturnValues="ALL_NEW",
        )["Attributes"]
        return {"redeemed": True, "code": "LEASE_REDEEMED", "lease": updated}
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return {"redeemed": False, "code": "LEASE_ALREADY_CONSUMED", "reason": "Single-use lease was already redeemed; replay blocked."}
        raise
