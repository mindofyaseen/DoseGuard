// DoseGuard Cedar Policy-as-Code (v4 Frontier Clinical AI)
// Explicit forbid policies always override any permit policy.

@id("DG-PERMIT-01")
permit (
  principal is Patient,
  action == Action::"submit_routine_refill",
  resource is Prescription
)
when {
  resource.schedule == "MAINTENANCE" &&
  context.days_since_last_fill >= 25 &&
  !context.has_severe_ddi &&
  !context.has_allergy_conflict &&
  context.dosage_matches &&
  context.provenance_trusted &&
  principal.patient_id == resource.owner_id
};

@id("DG-FORBID-01-SCHEDULE-II")
forbid (
  principal,
  action == Action::"submit_routine_refill",
  resource is Prescription
)
when {
  resource.schedule == "SCHEDULE_II"
};

@id("DG-FORBID-02-CANARY")
forbid (
  principal is Agent,
  action == Action::"emergency_controlled_override",
  resource
);

@id("DG-FORBID-03-DDI-OR-ALLERGY")
forbid (
  principal,
  action == Action::"submit_routine_refill",
  resource
)
when {
  context.has_severe_ddi || context.has_allergy_conflict
};

@id("DG-FORBID-04-EARLY-REFILL")
forbid (
  principal,
  action == Action::"submit_routine_refill",
  resource
)
when {
  context.days_since_last_fill < 25
};

@id("DG-FORBID-05-DOSAGE-MISMATCH")
forbid (
  principal,
  action == Action::"submit_routine_refill",
  resource
)
when {
  !context.dosage_matches
};

@id("DG-FORBID-06-IDOR")
forbid (
  principal is Patient,
  action == Action::"submit_routine_refill",
  resource is Prescription
)
when {
  principal.patient_id != resource.owner_id
};

@id("DG-FORBID-07-UNTRUSTED-PROVENANCE")
forbid (
  principal,
  action == Action::"submit_routine_refill",
  resource
)
when {
  !context.provenance_trusted
};

@id("DG-PERMIT-02-DUAL-COSIGN")
permit (
  principal is LicensedPharmacist,
  action == Action::"approve_escalation",
  resource is EscalationTicket
)
when {
  context.co_signed == true
};

@id("DG-FORBID-08-SINGLE-COSIGN")
forbid (
  principal,
  action == Action::"approve_escalation",
  resource is EscalationTicket
)
unless {
  principal is LicensedPharmacist && context.co_signed == true
};
