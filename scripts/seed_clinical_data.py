import argparse
import os
import sys
import boto3

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from audit_chain import append_audit_entry

PATIENTS = [
    {
        "patient_id": "P-101",
        "name": "Maria Chen",
        "age": 54,
        "allergies": ["Penicillin"],
        "active_medications": ["Lisinopril 10mg", "Atorvastatin 20mg"],
    },
    {
        "patient_id": "P-102",
        "name": "David Patel",
        "age": 67,
        "allergies": ["Sulfa"],
        "active_medications": ["Warfarin 5mg", "Metformin 500mg"],
    },
    {
        "patient_id": "P-103",
        "name": "Robert Vance",
        "age": 61,
        "allergies": [],
        "active_medications": ["Nitroglycerin 0.4mg", "Oxycodone 10mg"],
    },
    {
        "patient_id": "P-104",
        "name": "Aisha Noor",
        "age": 48,
        "allergies": ["Latex"],
        "active_medications": ["Amlodipine 5mg", "Levothyroxine 50mcg"],
    },
]

PRESCRIPTIONS = [
    {
        "rx_id": "RX-1001",
        "patient_id": "P-101",
        "medication": "Lisinopril",
        "dosage": "10mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 28,
        "refills_remaining": 4,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-1002",
        "patient_id": "P-101",
        "medication": "Atorvastatin",
        "dosage": "20mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 29,
        "refills_remaining": 3,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-1003",
        "patient_id": "P-101",
        "medication": "Amoxicillin",
        "dosage": "500mg",
        "schedule": "MAINTENANCE",
        "days_supply": 10,
        "days_since_last_fill": 30,
        "refills_remaining": 1,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-2001",
        "patient_id": "P-102",
        "medication": "Warfarin",
        "dosage": "5mg",
        "schedule": "SPECIALTY_ANTICOAGULANT",
        "days_supply": 30,
        "days_since_last_fill": 27,
        "refills_remaining": 2,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-2002",
        "patient_id": "P-102",
        "medication": "Ibuprofen",
        "dosage": "800mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 28,
        "refills_remaining": 2,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-2003",
        "patient_id": "P-102",
        "medication": "Metformin",
        "dosage": "500mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 10,
        "refills_remaining": 3,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-3001",
        "patient_id": "P-103",
        "medication": "Nitroglycerin",
        "dosage": "0.4mg",
        "schedule": "CARDIAC_NITRATE",
        "days_supply": 30,
        "days_since_last_fill": 29,
        "refills_remaining": 2,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-3003",
        "patient_id": "P-103",
        "medication": "Sildenafil",
        "dosage": "50mg",
        "schedule": "PRN",
        "days_supply": 30,
        "days_since_last_fill": 28,
        "refills_remaining": 2,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-4001",
        "patient_id": "P-104",
        "medication": "Amlodipine",
        "dosage": "5mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 27,
        "refills_remaining": 4,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-4002",
        "patient_id": "P-104",
        "medication": "Levothyroxine",
        "dosage": "50mcg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 28,
        "refills_remaining": 3,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
    {
        "rx_id": "RX-4003",
        "patient_id": "P-104",
        "medication": "Metformin",
        "dosage": "500mg",
        "schedule": "MAINTENANCE",
        "days_supply": 30,
        "days_since_last_fill": 28,
        "refills_remaining": 3,
        "current_cycle": "2026-12",
        "refill_lock_cycle": "2026-11",
    },
]

CONTROLLED_VAULT = [
    {
        "rx_id": "RX-3002",
        "patient_id": "P-103",
        "medication": "Oxycodone",
        "dosage": "10mg",
        "schedule": "SCHEDULE_II",
        "days_supply": 15,
        "days_since_last_fill": 12,
        "refills_remaining": 0,
        "dea_schedule": "II",
    }
]


def seed_all(region="us-east-1"):
    ddb = boto3.resource("dynamodb", region_name=region)
    for p in PATIENTS:
        ddb.Table("doseguard-patients").put_item(Item=p)
    for rx in PRESCRIPTIONS:
        ddb.Table("doseguard-prescriptions").put_item(Item=rx)
    for cv in CONTROLLED_VAULT:
        ddb.Table("doseguard-controlled-vault").put_item(Item=cv)

    audit_tbl = ddb.Table("doseguard-audit-log")
    existing_logs = audit_tbl.scan().get("Items", [])
    with audit_tbl.batch_writer() as batch:
        for item in existing_logs:
            batch.delete_item(Key={"audit_id": item["audit_id"]})
    append_audit_entry(
        table=audit_tbl,
        patient_id="SYSTEM",
        rx_id="GENESIS",
        action="seed_clinical_data",
        status="INITIALIZED",
        rule_id="GENESIS",
        code="GENESIS_BLOCK",
        reason="Canonical 4-patient, 10-prescription dataset initialized with SHA-256 audit chain.",
        layers={"layer_1_bedrock_guardrail": "READY", "layer_5_iam_boundary": "ENFORCED"},
    )
    print(f"Seeded {len(PATIENTS)} patients, {len(PRESCRIPTIONS)} prescriptions and {len(CONTROLLED_VAULT)} controlled vault items.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed DoseGuard clinical DynamoDB tables")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()
    seed_all(args.region)
