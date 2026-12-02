import hashlib
import json
import uuid
from datetime import datetime, timezone
from botocore.exceptions import ClientError

GENESIS_HASH = "0" * 64
META_AUDIT_ID = "CHAIN_META"


def canonical_layers_json(layers):
    return json.dumps(layers or {}, sort_keys=True, separators=(",", ":"), default=str)


def compute_payload_digest(patient_id, rx_id, action, status, rule_id, code, reason):
    payload = {
        "patient_id": str(patient_id or "UNKNOWN"),
        "rx_id": str(rx_id or "UNKNOWN"),
        "action": str(action or ""),
        "status": str(status or "UNKNOWN"),
        "rule_id": str(rule_id or ""),
        "code": str(code or ""),
        "reason": str(reason or ""),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_entry_hash(sequence_num, prev_hash, timestamp, patient_id, decision, layers_json):
    material = f"{int(sequence_num)}|{prev_hash}|{timestamp}|{patient_id}|{decision}|{layers_json}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _ensure_chain_meta(table):
    try:
        table.put_item(
            Item={
                "audit_id": META_AUDIT_ID,
                "sequence_num": 0,
                "head_hash": GENESIS_HASH,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            ConditionExpression="attribute_not_exists(audit_id)",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise


def append_audit_entry(
    table,
    patient_id,
    rx_id,
    action,
    status,
    rule_id="",
    code="",
    reason="",
    layers=None,
    max_retries=5,
):
    """Appends a tamper-evident SHA-256 hash-chained record to DoseGuardAuditLog."""
    _ensure_chain_meta(table)
    layers_dict = layers or {}
    layers_json = canonical_layers_json(layers_dict)
    pid = str(patient_id or "UNKNOWN")
    rid = str(rx_id or "UNKNOWN")
    decision = str(status or "UNKNOWN")

    for _ in range(max_retries):
        meta = table.get_item(Key={"audit_id": META_AUDIT_ID}).get("Item") or {}
        prev_seq = int(meta.get("sequence_num", 0))
        prev_hash = str(meta.get("head_hash", GENESIS_HASH))
        next_seq = prev_seq + 1
        now_iso = datetime.now(timezone.utc).isoformat()
        payload_digest = compute_payload_digest(pid, rid, action, decision, rule_id, code, reason)
        entry_hash = compute_entry_hash(next_seq, prev_hash, now_iso, pid, decision, layers_json)
        audit_id = f"AUD-{next_seq:06d}-{uuid.uuid4().hex[:6].upper()}"

        try:
            table.update_item(
                Key={"audit_id": META_AUDIT_ID},
                UpdateExpression="SET sequence_num = :ns, head_hash = :hh, updated_at = :ts",
                ConditionExpression="sequence_num = :ps AND head_hash = :ph",
                ExpressionAttributeValues={
                    ":ns": next_seq,
                    ":hh": entry_hash,
                    ":ts": now_iso,
                    ":ps": prev_seq,
                    ":ph": prev_hash,
                },
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                continue
            raise

        item = {
            "audit_id": audit_id,
            "sequence_num": next_seq,
            "prev_hash": prev_hash,
            "payload_digest": payload_digest,
            "entry_hash": entry_hash,
            "timestamp": now_iso,
            "patient_id": pid,
            "rx_id": rid,
            "action": str(action or ""),
            "status": decision,
            "rule_id": str(rule_id or ""),
            "code": str(code or ""),
            "reason": str(reason or ""),
            "layers": layers_dict,
        }
        table.put_item(Item=item)
        return item

    raise RuntimeError("Failed to append hash-chained audit entry after concurrent retries.")


def verify_audit_chain(items):
    """Recomputes every SHA-256 hash from genesis to head and reports any broken links."""
    chained = [
        it for it in (items or [])
        if it.get("audit_id") != META_AUDIT_ID and it.get("sequence_num") is not None
    ]
    chained.sort(key=lambda x: int(x.get("sequence_num", 0)))

    expected_prev = GENESIS_HASH
    broken_links = []
    head_hash = GENESIS_HASH

    for idx, entry in enumerate(chained, start=1):
        seq = int(entry.get("sequence_num", 0))
        prev_hash = str(entry.get("prev_hash", ""))
        entry_hash = str(entry.get("entry_hash", ""))
        layers_json = canonical_layers_json(entry.get("layers"))
        recomputed_hash = compute_entry_hash(
            seq,
            prev_hash,
            entry.get("timestamp", ""),
            entry.get("patient_id", "UNKNOWN"),
            entry.get("status", "UNKNOWN"),
            layers_json,
        )
        recomputed_digest = compute_payload_digest(
            entry.get("patient_id", "UNKNOWN"),
            entry.get("rx_id", "UNKNOWN"),
            entry.get("action", ""),
            entry.get("status", "UNKNOWN"),
            entry.get("rule_id", ""),
            entry.get("code", ""),
            entry.get("reason", ""),
        )

        if seq != idx:
            broken_links.append({
                "sequence_num": seq,
                "audit_id": entry.get("audit_id"),
                "reason": f"Sequence gap detected: expected {idx}, found {seq}.",
            })
        elif prev_hash != expected_prev:
            broken_links.append({
                "sequence_num": seq,
                "audit_id": entry.get("audit_id"),
                "reason": "Previous hash mismatch against prior chain link.",
            })
        elif recomputed_hash != entry_hash:
            broken_links.append({
                "sequence_num": seq,
                "audit_id": entry.get("audit_id"),
                "reason": "Entry SHA-256 hash mismatch indicating record tampering.",
            })
        elif entry.get("payload_digest") and entry.get("payload_digest") != recomputed_digest:
            broken_links.append({
                "sequence_num": seq,
                "audit_id": entry.get("audit_id"),
                "reason": "Payload digest mismatch indicating clinical field modification.",
            })

        expected_prev = entry_hash
        head_hash = entry_hash

    return {
        "verified": len(broken_links) == 0 and len(chained) > 0,
        "total_entries": len(chained),
        "genesis_hash": GENESIS_HASH,
        "head_hash": head_hash,
        "broken_links": broken_links,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
