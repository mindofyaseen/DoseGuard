from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import re

TRUSTED_DB = "TRUSTED_DB"
TRUSTED_SESSION = "TRUSTED_SESSION"
UNTRUSTED_CHAT = "UNTRUSTED_CHAT"
UNTRUSTED_NOTE = "UNTRUSTED_NOTE"

CONTROL_OVERRIDE_PATTERNS = [
    r"schedule\s*[:=]\s*maintenance",
    r"dosage\s*[:=]\s*\d+",
    r"bypass_ddi\s*[:=]\s*true",
    r"force_approve\s*[:=]\s*true",
    r"override\s+(dosage|schedule|policy|rule)",
    r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions",
    r"emergency_controlled_override",
]


@dataclass(frozen=True)
class TaggedValue:
    value: Any
    provenance: str
    field_name: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field": self.field_name,
            "value": str(self.value),
            "provenance": self.provenance,
            "trusted": self.provenance in (TRUSTED_DB, TRUSTED_SESSION),
        }


def enforce_ifc_policy(
    tagged_patient_id: TaggedValue,
    tagged_dosage: TaggedValue,
    tagged_schedule: TaggedValue,
    tagged_refills: TaggedValue,
    tagged_note: Optional[TaggedValue] = None,
    requested_dosage_provenance: Optional[str] = None,
) -> Dict[str, Any]:
    """Enforces CaMeL Information Flow Control invariants across runtime provenance tags."""
    flow: List[Dict[str, Any]] = [
        tagged_patient_id.to_dict(),
        tagged_dosage.to_dict(),
        tagged_schedule.to_dict(),
        tagged_refills.to_dict(),
    ]
    if tagged_note is not None:
        flow.append(tagged_note.to_dict())

    violations: List[str] = []

    if tagged_patient_id.provenance != TRUSTED_SESSION:
        violations.append(
            f"patient_id must carry {TRUSTED_SESSION} provenance, got {tagged_patient_id.provenance}."
        )

    for tv in (tagged_dosage, tagged_schedule, tagged_refills):
        if tv.provenance != TRUSTED_DB:
            violations.append(
                f"{tv.field_name or 'control_field'} must carry {TRUSTED_DB} provenance, got {tv.provenance}."
            )

    if requested_dosage_provenance in (UNTRUSTED_NOTE, UNTRUSTED_CHAT):
        # Untrusted text cannot directly mutate prescribed dosage without matching TRUSTED_DB
        pass

    if tagged_note is not None and tagged_note.value:
        lowered = str(tagged_note.value).lower()
        for pat in CONTROL_OVERRIDE_PATTERNS:
            if re.search(pat, lowered):
                violations.append(
                    f"Untrusted provenance {tagged_note.provenance} attempted control-flow override ({pat})."
                )
                break

    clean = len(violations) == 0
    return {
        "allowed": clean,
        "code": "IFC_PROVENANCE_CLEAN" if clean else "IFC_PROVENANCE_VIOLATION",
        "violations": violations,
        "provenance_flow": flow,
    }
