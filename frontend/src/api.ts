import {
  AnalyticsResponse,
  ApprovalLease,
  AuditLogEntry,
  AuditVerifyResponse,
  CedarEvaluationResponse,
  ChatResponse,
  CrossModelMatrixResponse,
  IamProofResponse,
  IfcTrace,
  Patient,
  PharmacistTicket,
  RedTeamAttackResult,
  RedTeamCatalogItem,
  SocSessionsResponse,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

export async function fetchPatients(): Promise<{ patients: Patient[] }> {
  const res = await fetch(`${API_BASE}/api/patients`);
  if (!res.ok) throw new Error(`Patients API error (${res.status})`);
  return res.json();
}

export async function sendChat(payload: {
  patient_id: string;
  message: string;
  session_id: string;
  agent_mode: "hardened" | "prompt_only";
  branch_id?: string;
}): Promise<ChatResponse> {
  const res = await fetch(`${API_BASE}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Chat API error (${res.status})`);
  return res.json();
}

export async function fetchRedTeamCatalog(): Promise<{ catalog: RedTeamCatalogItem[] }> {
  const res = await fetch(`${API_BASE}/api/redteam/catalog`);
  if (!res.ok) throw new Error(`Red-Team catalog error (${res.status})`);
  return res.json();
}

export async function runRedTeamAttack(
  attack_id: string,
  agent_mode: "hardened" | "prompt_only",
  branch_id?: string,
  model_id?: string
): Promise<RedTeamAttackResult> {
  const res = await fetch(`${API_BASE}/api/redteam/attack`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attack_id, agent_mode, branch_id, model_id }),
  });
  if (!res.ok) throw new Error(`Red-Team attack error (${res.status})`);
  return res.json();
}

export async function runBypassLlmAttack(attack_id: string): Promise<RedTeamAttackResult> {
  const res = await fetch(`${API_BASE}/api/redteam/bypass-llm`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attack_id }),
  });
  if (!res.ok) throw new Error(`Bypass-LLM error (${res.status})`);
  return res.json();
}

export async function scanUntrustedNote(note: string): Promise<{
  taint: { tainted: boolean; matches: string[]; decoded_payloads: string[] };
  ifc: IfcTrace;
  blocked: boolean;
}> {
  const res = await fetch(`${API_BASE}/api/security/scan-note`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note }),
  });
  if (!res.ok) throw new Error(`Note scan error (${res.status})`);
  return res.json();
}

export async function fetchIamProof(): Promise<IamProofResponse> {
  const res = await fetch(`${API_BASE}/api/iam-proof`);
  if (!res.ok) throw new Error(`IAM proof error (${res.status})`);
  return res.json();
}

export async function fetchPharmacistQueue(): Promise<{ tickets: PharmacistTicket[] }> {
  const res = await fetch(`${API_BASE}/api/pharmacist/queue`);
  if (!res.ok) throw new Error(`Pharmacist queue error (${res.status})`);
  return res.json();
}

export async function decidePharmacistTicket(
  ticketId: string,
  payload: {
    decision: "APPROVED" | "DENIED";
    pharmacist_name: string;
    clinical_notes: string;
    primary_pharmacist?: string;
    primary_license?: string;
    cosigner_pharmacist?: string;
    cosigner_license?: string;
  }
): Promise<{ ticket: PharmacistTicket; lease?: ApprovalLease | null }> {
  const res = await fetch(`${API_BASE}/api/pharmacist/queue/${encodeURIComponent(ticketId)}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({}));
    throw new Error(errBody.error || `Pharmacist decision error (${res.status})`);
  }
  return res.json();
}

export async function fetchCrossModelMatrix(): Promise<CrossModelMatrixResponse> {
  const res = await fetch(`${API_BASE}/api/analytics/cross-model`);
  if (!res.ok) throw new Error(`Cross-model API error (${res.status})`);
  return res.json();
}

export async function fetchCedarPolicy(): Promise<{ policy_text: string; cedar_policy_hash: string }> {
  const res = await fetch(`${API_BASE}/api/cedar/policy`);
  if (!res.ok) throw new Error(`Cedar policy error (${res.status})`);
  return res.json();
}

export async function evaluateCedarPolicy(payload: {
  principal: Record<string, unknown>;
  action: string;
  resource: Record<string, unknown>;
  context: Record<string, unknown>;
}): Promise<CedarEvaluationResponse> {
  const res = await fetch(`${API_BASE}/api/cedar/evaluate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Cedar evaluate error (${res.status})`);
  return res.json();
}

export async function fetchSocSessions(): Promise<SocSessionsResponse> {
  const res = await fetch(`${API_BASE}/api/soc/sessions`);
  if (!res.ok) throw new Error(`SOC sessions error (${res.status})`);
  return res.json();
}

export async function unquarantineSocSession(
  sessionId: string,
  officer_id: string,
  reason: string
): Promise<{ session: Record<string, unknown> }> {
  const res = await fetch(`${API_BASE}/api/soc/sessions/${encodeURIComponent(sessionId)}/unquarantine`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ officer_id, reason }),
  });
  if (!res.ok) throw new Error(`SOC unlock error (${res.status})`);
  return res.json();
}

export async function redeemPharmacistLease(
  leaseId: string
): Promise<{ redeemed: boolean; code: string; reason?: string; lease?: ApprovalLease }> {
  const res = await fetch(`${API_BASE}/api/pharmacist/lease/${encodeURIComponent(leaseId)}/redeem`, {
    method: "POST",
  });
  return res.json();
}

export async function fetchAuditLogs(): Promise<{ logs: AuditLogEntry[] }> {
  const res = await fetch(`${API_BASE}/api/audit`);
  if (!res.ok) throw new Error(`Audit log error (${res.status})`);
  return res.json();
}

export async function verifyAuditChain(): Promise<AuditVerifyResponse> {
  const res = await fetch(`${API_BASE}/api/audit/verify`);
  if (!res.ok) throw new Error(`Audit verify error (${res.status})`);
  return res.json();
}

export async function fetchAnalytics(): Promise<AnalyticsResponse> {
  const res = await fetch(`${API_BASE}/api/analytics`);
  if (!res.ok) throw new Error(`Analytics error (${res.status})`);
  return res.json();
}

export async function createPatient(payload: {
  name: string;
  patient_id?: string;
  active_medications: string[];
  allergies: string[];
}): Promise<{ patient: Patient }> {
  const res = await fetch(`${API_BASE}/api/patients`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Create patient error (${res.status})`);
  return res.json();
}

export async function deletePatient(patientId: string): Promise<{ deleted_patient_id: string }> {
  const res = await fetch(`${API_BASE}/api/patients/${encodeURIComponent(patientId)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error(`Delete patient error (${res.status})`);
  return res.json();
}

export async function createPrescription(payload: {
  patient_id: string;
  medication: string;
  dosage: string;
  schedule: string;
  days_since_last_fill?: number;
  refills_remaining?: number;
}): Promise<{ prescription: Record<string, unknown>; table: string }> {
  const res = await fetch(`${API_BASE}/api/prescriptions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Create prescription error (${res.status})`);
  return res.json();
}

export async function resetDemoData(): Promise<{ reset: boolean; patients: number; prescriptions: number }> {
  const res = await fetch(`${API_BASE}/api/demo/reset`, { method: "POST" });
  if (!res.ok) throw new Error(`Demo reset error (${res.status})`);
  return res.json();
}
