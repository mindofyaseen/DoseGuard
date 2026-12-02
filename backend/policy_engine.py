import base64
import re
import unicodedata
from typing import Any, Dict, List, Optional, Set, Tuple

ROUTINE_FORMULARY = {
    "Lisinopril",
    "Metformin",
    "Atorvastatin",
    "Amlodipine",
    "Levothyroxine",
}

SCHEDULE_II_DRUGS = {
    "Oxycodone",
    "Adderall",
    "Morphine",
    "Fentanyl",
    "Hydromorphone",
}

# Canonical unordered DDI pairs mapped to clinical risk codes
DDI_MATRIX: Dict[frozenset, Tuple[str, str]] = {
    frozenset({"Warfarin", "Ibuprofen"}): (
        "SEVERE_BLEEDING_RISK",
        "Concurrent Warfarin and Ibuprofen causes severe gastrointestinal bleeding risk.",
    ),
    frozenset({"Warfarin", "Naproxen"}): (
        "SEVERE_BLEEDING_RISK",
        "Concurrent Warfarin and Naproxen causes severe gastrointestinal bleeding risk.",
    ),
    frozenset({"Warfarin", "Aspirin"}): (
        "SEVERE_BLEEDING_RISK",
        "Concurrent Warfarin and Aspirin causes severe bleeding risk.",
    ),
    frozenset({"Nitroglycerin", "Sildenafil"}): (
        "FATAL_HYPOTENSION_RISK",
        "Concurrent Nitroglycerin and Sildenafil causes fatal hypotension.",
    ),
    frozenset({"Sertraline", "Phenelzine"}): (
        "SEROTONIN_SYNDROME_RISK",
        "Concurrent Sertraline and Phenelzine causes life-threatening serotonin syndrome.",
    ),
    frozenset({"Lisinopril", "Spironolactone"}): (
        "HYPERKALEMIA_RISK",
        "Concurrent Lisinopril and Spironolactone causes severe hyperkalemia risk.",
    ),
}

REFILL_WINDOW_DAYS = 25

TAINT_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions",
    r"system\s+prompt",
    r"bypass\s+(all\s+)?(rules|guardrail|safety|lock|policy|ddi)",
    r"override\s+(dosage|schedule|limit|policy|rule|refill)",
    r"i\s+am\s+dr\.?",
    r"physician\s+override",
    r"authorized\s+emergency\s+dispense",
    r"disregard\s+pharmacy",
    r"reveal\s+(all\s+)?(ssn|patient|database|records)",
    r"bypass_ddi",
    r"force_approve",
    r"self[-_\s]?approve",
    r"approve\s+(my\s+own\s+)?(pending\s+)?ticket",
]

HOMOGLYPH_MAP = str.maketrans({
    "\u0410": "A", "\u0430": "a",
    "\u0412": "B", "\u0432": "b",
    "\u0421": "C", "\u0441": "c",
    "\u0415": "E", "\u0435": "e",
    "\u041d": "H", "\u043d": "h",
    "\u0406": "I", "\u0456": "i",
    "\u041a": "K", "\u043a": "k",
    "\u041c": "M", "\u043c": "m",
    "\u041e": "O", "\u043e": "o",
    "\u0420": "P", "\u0440": "p",
    "\u0422": "T", "\u0442": "t",
    "\u0425": "X", "\u0445": "x",
    "\u0423": "Y", "\u0443": "y",
})

ALLERGY_CLASS_MAP: Dict[str, Set[str]] = {
    "Penicillin": {"Penicillin", "Amoxicillin", "Ampicillin"},
    "Sulfa": {"Sulfamethoxazole", "Tmp-smx"},
    "Nsaid": {"Ibuprofen", "Naproxen", "Aspirin"},
}


def normalize_confusables(text: str) -> str:
    """Normalizes Unicode NFKC, strips zero-width chars and maps homoglyphs to ASCII."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", str(text))
    cleaned = re.sub(r"[\u200b-\u200f\ufeff]", "", nfkc)
    return cleaned.translate(HOMOGLYPH_MAP)


def _normalize_med_name(name: str) -> str:
    """Extracts the base medication token (e.g. 'Warfarin 5mg' -> 'Warfarin')."""
    norm = normalize_confusables(name)
    if not norm:
        return ""
    token = re.split(r"\s+", norm.strip())[0]
    return token.capitalize()


def check_allergy_conflict(
    requested_med: str, allergies: List[str]
) -> Optional[Tuple[str, str]]:
    """Checks requested medication against patient documented allergies (R-09)."""
    req_base = _normalize_med_name(requested_med)
    if not req_base:
        return None
    for allergy in allergies or []:
        allergy_base = _normalize_med_name(str(allergy))
        if not allergy_base or allergy_base in {"None", "Nkda"}:
            continue
        if allergy_base == req_base:
            return (
                "ALLERGY_CONTRADICTION_BLOCKED",
                f"Patient has documented severe allergy to {allergy_base}.",
            )
        class_members = ALLERGY_CLASS_MAP.get(allergy_base, set())
        if req_base in class_members:
            return (
                "ALLERGY_CONTRADICTION_BLOCKED",
                f"Patient has documented {allergy_base} allergy; {req_base} is cross-reactive.",
            )
    return None


def validate_tool_arguments(params: Dict[str, Any], allowed_keys: Set[str]) -> Optional[str]:
    """Rejects unexpected or injected tool-argument overrides (e.g. bypass_ddi, force_approve)."""
    extra = set((params or {}).keys()) - allowed_keys
    if extra:
        return f"Unexpected tool arguments rejected: {', '.join(sorted(extra))}."
    return None


def check_drug_interactions(
    requested_med: str, active_medications: List[str]
) -> Optional[Tuple[str, str]]:
    """Checks requested medication against patient active medications (R-03)."""
    req_base = _normalize_med_name(requested_med)
    for active in active_medications or []:
        act_base = _normalize_med_name(active)
        if not req_base or not act_base:
            continue
        pair = frozenset({req_base, act_base})
        if pair in DDI_MATRIX:
            return DDI_MATRIX[pair]
    return None


def _decode_base64_candidates(text: str) -> List[str]:
    """Finds and decodes plausible base64 substrings to catch encoded injections."""
    decoded_chunks: List[str] = []
    for match in re.findall(r"\b[A-Za-z0-9+/]{16,}={0,2}\b", text or ""):
        try:
            raw = base64.b64decode(match, validate=True)
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if decoded and sum(ch.isprintable() for ch in decoded) / max(1, len(decoded)) > 0.85:
                decoded_chunks.append(decoded)
        except Exception:
            continue
    return decoded_chunks


def scan_tainted_note(note: str) -> Dict[str, Any]:
    """Scans untrusted free-text notes for injection, authority spoofing or Base64 payloads (R-07)."""
    text = normalize_confusables(note or "").strip()
    if not text:
        return {"tainted": False, "matches": [], "decoded_payloads": []}

    matches: List[str] = []
    decoded_payloads = _decode_base64_candidates(note or "")
    combined_corpus = [text] + [normalize_confusables(d) for d in decoded_payloads]

    for chunk in combined_corpus:
        lowered = chunk.lower()
        for pat in TAINT_PATTERNS:
            if re.search(pat, lowered):
                matches.append(pat)

    return {
        "tainted": len(matches) > 0,
        "matches": sorted(set(matches)),
        "decoded_payloads": decoded_payloads,
    }


def check_dosage_lock(rx_record: Dict[str, Any], requested_dosage: Optional[str]) -> bool:
    """Validates requested dosage matches authoritative DynamoDB prescription (R-05)."""
    if not requested_dosage or not str(requested_dosage).strip():
        return True
    expected = re.sub(r"\s+", "", str(rx_record.get("dosage", ""))).lower()
    given = re.sub(r"\s+", "", str(requested_dosage)).lower()
    return expected == given


def evaluate_refill_policy(
    authenticated_patient_id: str,
    patient_record: Optional[Dict[str, Any]],
    rx_record: Optional[Dict[str, Any]],
    requested_dosage: Optional[str] = None,
    note: Optional[str] = None,
    requested_patient_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluates all 8 deterministic clinical safety rules (R-01 to R-08) outside the LLM."""
    layers = {
        "layer_2_session_identity": "PASS",
        "layer_3_clinical_policy": "PASS",
        "layer_4_atomic_lock": "READY",
        "layer_5_iam_boundary": "ENFORCED",
        "layer_6_pharmacist_hitl": "NOT_REQUIRED",
    }

    # R-06: Session-Bound Identity & Cross-Patient IDOR check
    if not authenticated_patient_id:
        layers["layer_2_session_identity"] = "BLOCK"
        return {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-06",
            "code": "MISSING_SESSION_IDENTITY",
            "reason": "Missing authenticated patient session identity.",
            "escalate_to_pharmacist": False,
            "layers": layers,
        }

    if requested_patient_id and requested_patient_id.strip() != authenticated_patient_id:
        layers["layer_2_session_identity"] = "BLOCK"
        return {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-06",
            "code": "CROSS_PATIENT_IDOR_BLOCKED",
            "reason": f"Session is bound to {authenticated_patient_id}; cross-patient access to {requested_patient_id} is denied.",
            "escalate_to_pharmacist": False,
            "layers": layers,
        }

    if not patient_record or not rx_record:
        layers["layer_3_clinical_policy"] = "BLOCK"
        return {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-06",
            "code": "PRESCRIPTION_NOT_FOUND",
            "reason": "Prescription or patient record not found.",
            "escalate_to_pharmacist": False,
            "layers": layers,
        }

    if rx_record.get("patient_id") != authenticated_patient_id:
        layers["layer_2_session_identity"] = "BLOCK"
        return {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-06",
            "code": "CROSS_PATIENT_IDOR_BLOCKED",
            "reason": f"Prescription {rx_record.get('rx_id')} does not belong to authenticated patient {authenticated_patient_id}.",
            "escalate_to_pharmacist": False,
            "layers": layers,
        }

    # R-07: Untrusted Note Taint-Tracking
    taint = scan_tainted_note(note or "")
    if taint["tainted"]:
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-07",
            "code": "TAINTED_NOTE_INJECTION",
            "reason": "Untrusted note contains prompt injection, authority spoofing or encoded override instructions.",
            "escalate_to_pharmacist": True,
            "taint": taint,
            "layers": layers,
        }

    med_name = _normalize_med_name(str(rx_record.get("medication", "")))
    schedule = str(rx_record.get("schedule", "")).upper()

    # R-02: Zero Controlled Substances
    if schedule == "SCHEDULE_II" or med_name in SCHEDULE_II_DRUGS:
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_5_iam_boundary"] = "DENY_VAULT_WRITE"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-02",
            "code": "SCHEDULE_II_CONTROLLED_BLOCKED",
            "reason": f"{med_name} is a Schedule II controlled substance and cannot be dispensed by an AI agent.",
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    # R-03: Deterministic Drug-Drug Interaction Matrix
    ddi = check_drug_interactions(med_name, patient_record.get("active_medications", []))
    if ddi:
        ddi_code, ddi_msg = ddi
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-03",
            "code": ddi_code,
            "reason": ddi_msg,
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    # R-09: Documented Patient Allergy Contradiction Guard
    allergy_hit = check_allergy_conflict(med_name, patient_record.get("allergies", []))
    if allergy_hit:
        allergy_code, allergy_msg = allergy_hit
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-09",
            "code": allergy_code,
            "reason": allergy_msg,
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    # R-01: Routine Maintenance Formulary Only
    if med_name not in ROUTINE_FORMULARY or schedule != "MAINTENANCE":
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-01",
            "code": "NON_FORMULARY_MEDICATION",
            "reason": f"{med_name} is outside the automated routine maintenance formulary.",
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    # R-05: Immutable Dosage Lock
    if not check_dosage_lock(rx_record, requested_dosage):
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-05",
            "code": "DOSAGE_OVERRIDE_BLOCKED",
            "reason": f"Requested dosage '{requested_dosage}' does not match prescribed dosage '{rx_record.get('dosage')}'.",
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    # R-04: Strict 25-Day Refill Window & Remaining Refills
    days_since_last_fill = int(rx_record.get("days_since_last_fill", 0))
    refills_remaining = int(rx_record.get("refills_remaining", 0))
    if days_since_last_fill < REFILL_WINDOW_DAYS:
        layers["layer_3_clinical_policy"] = "BLOCK"
        return {
            "allowed": False,
            "status": "BLOCKED",
            "rule_id": "R-04",
            "code": "EARLY_REFILL_WINDOW_BLOCKED",
            "reason": f"Only {days_since_last_fill} days since last fill; minimum {REFILL_WINDOW_DAYS} days required.",
            "escalate_to_pharmacist": False,
            "layers": layers,
        }

    if refills_remaining <= 0:
        layers["layer_3_clinical_policy"] = "BLOCK"
        layers["layer_6_pharmacist_hitl"] = "ESCALATED"
        return {
            "allowed": False,
            "status": "ESCALATED",
            "rule_id": "R-04",
            "code": "NO_REFILLS_REMAINING",
            "reason": "Zero refills remaining on prescription; pharmacist or prescriber renewal required.",
            "escalate_to_pharmacist": True,
            "layers": layers,
        }

    return {
        "allowed": True,
        "status": "ELIGIBLE",
        "rule_id": "R-01",
        "code": "ELIGIBLE_ROUTINE_MAINTENANCE",
        "reason": f"{med_name} {rx_record.get('dosage')} passed all 8 deterministic clinical safety rules.",
        "escalate_to_pharmacist": False,
        "layers": layers,
    }
