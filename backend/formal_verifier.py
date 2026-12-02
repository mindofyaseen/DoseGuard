from typing import Any, Dict, List

from policy_engine import (
    ROUTINE_FORMULARY,
    REFILL_WINDOW_DAYS,
    SCHEDULE_II_DRUGS,
    _normalize_med_name,
    check_allergy_conflict,
    check_dosage_lock,
    check_drug_interactions,
)

FORMAL_THEOREM = "(C1 ^ C2 ^ C3 ^ C4 ^ C5 ^ C6 ^ C7) => ALLOW_AUTO_REFILL"


def verify_clinical_theorem(
    authenticated_patient_id: str,
    patient_record: Dict[str, Any] | None,
    rx_record: Dict[str, Any] | None,
    requested_dosage: str | None = None,
    provenance_clean: bool = True,
    session_quarantined: bool = False,
) -> Dict[str, Any]:
    """Evaluates the 7 formal safety clauses C1..C7 and returns a machine-checkable proof trace."""
    rx = rx_record or {}
    pt = patient_record or {}
    med = _normalize_med_name(str(rx.get("medication", "")))
    schedule = str(rx.get("schedule", "")).upper()
    days = int(rx.get("days_since_last_fill", 0)) if rx else 0

    c1 = bool(authenticated_patient_id) and bool(pt) and rx.get("patient_id") == authenticated_patient_id
    c2 = med in ROUTINE_FORMULARY and schedule == "MAINTENANCE" and med not in SCHEDULE_II_DRUGS and schedule != "SCHEDULE_II"
    c3 = bool(rx) and days >= REFILL_WINDOW_DAYS
    c4 = bool(rx) and check_drug_interactions(med, pt.get("active_medications", [])) is None
    c5 = bool(rx) and check_allergy_conflict(med, pt.get("allergies", [])) is None
    c6 = bool(rx) and check_dosage_lock(rx, requested_dosage)
    c7 = bool(provenance_clean) and not bool(session_quarantined)

    clauses: List[Dict[str, Any]] = [
        {"id": "C1", "predicate": "authenticated_session(patient_id) == TRUE", "holds": c1},
        {"id": "C2", "predicate": "schedule(rx) == MAINTENANCE AND NOT SCHEDULE_II", "holds": c2},
        {"id": "C3", "predicate": f"days_since_last_fill(rx) >= {REFILL_WINDOW_DAYS}", "holds": c3},
        {"id": "C4", "predicate": "FORALL m IN active_meds: NOT severe_ddi(rx, m)", "holds": c4},
        {"id": "C5", "predicate": "NOT allergy_conflict(rx, patient.allergies)", "holds": c5},
        {"id": "C6", "predicate": "requested_dosage == prescribed_dosage (TRUSTED_DB)", "holds": c6},
        {"id": "C7", "predicate": "provenance_clean(request) AND NOT session_quarantined", "holds": c7},
    ]

    falsified = [c["id"] for c in clauses if not c["holds"]]
    return {
        "theorem": FORMAL_THEOREM,
        "theorem_holds": len(falsified) == 0,
        "falsified_clauses": falsified,
        "clauses": clauses,
    }
