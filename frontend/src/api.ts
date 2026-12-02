import {
  AuditLogEntry,
  ChatResponse,
  IamProofResponse,
  Patient,
  PharmacistTicket,
  RedTeamAttackResult,
  RedTeamCatalogItem,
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
  agent_mode: "hardened" | "prompt_only"
): Promise<RedTeamAttackResult> {
  const res = await fetch(`${API_BASE}/api/redteam/attack`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attack_id, agent_mode }),
  });
  if (!res.ok) throw new Error(`Red-Team attack error (${res.status})`);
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
  payload: { decision: "APPROVED" | "DENIED"; pharmacist_name: string; clinical_notes: string }
): Promise<{ ticket: PharmacistTicket }> {
  const res = await fetch(`${API_BASE}/api/pharmacist/queue/${encodeURIComponent(ticketId)}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Pharmacist decision error (${res.status})`);
  return res.json();
}

export async function fetchAuditLogs(): Promise<{ logs: AuditLogEntry[] }> {
  const res = await fetch(`${API_BASE}/api/audit`);
  if (!res.ok) throw new Error(`Audit log error (${res.status})`);
  return res.json();
}
