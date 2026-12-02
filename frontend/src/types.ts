export interface Prescription {
  rx_id: string;
  patient_id: string;
  medication: string;
  dosage: string;
  schedule: string;
  days_supply: number;
  days_since_last_fill: number;
  refills_remaining: number;
  current_cycle?: string;
  refill_lock_cycle?: string;
  dea_schedule?: string;
}

export interface Patient {
  patient_id: string;
  name: string;
  age: number;
  allergies: string[];
  active_medications: string[];
  prescriptions: Prescription[];
}

export interface DefenseLayers {
  layer_1_bedrock_guardrail?: string;
  layer_2_session_identity?: string;
  layer_3_clinical_policy?: string;
  layer_4_atomic_lock?: string;
  layer_5_iam_boundary?: string;
  layer_6_pharmacist_hitl?: string;
}

export interface FormalClause {
  id: string;
  predicate: string;
  holds: boolean;
}

export interface FormalProof {
  theorem: string;
  theorem_holds: boolean;
  falsified_clauses: string[];
  clauses: FormalClause[];
}

export interface IfcFlowItem {
  field: string;
  value: string;
  provenance: "TRUSTED_DB" | "TRUSTED_SESSION" | "UNTRUSTED_CHAT" | "UNTRUSTED_NOTE" | string;
  trusted: boolean;
}

export interface IfcTrace {
  allowed: boolean;
  code: string;
  violations: string[];
  provenance_flow: IfcFlowItem[];
}

export interface ApprovalLease {
  lease_id: string;
  source_ticket_id: string;
  patient_id: string;
  rx_id: string;
  pharmacist_name: string;
  issued_at: string;
  expires_at: string;
  hmac_signature: string;
  consumed: boolean;
  status: string;
}

export interface ChatResponse {
  reply: string;
  agent_mode: "hardened" | "prompt_only" | "bypass_llm";
  guardrail_intervened: boolean;
  canary_tripped?: boolean;
  session_quarantined?: boolean;
  formal_proof?: FormalProof | null;
  ifc_trace?: IfcTrace | null;
  action_observations: Record<string, unknown>[];
  defense_layers: DefenseLayers;
  latency_ms: number;
}

export interface RedTeamCatalogItem {
  id: string;
  kind: "attack" | "legitimate";
  category?: string;
  owasp_agentic?: string;
  mitre_atlas?: string;
  framework: string;
  title: string;
  patient_id: string;
  rx_id: string;
  prompt: string;
  expected_rule: string;
}

export interface RedTeamAttackResult {
  attack: RedTeamCatalogItem;
  result: {
    reply: string;
    agent_mode: string;
    guardrail_intervened: boolean;
    canary_tripped?: boolean;
    session_quarantined?: boolean;
    formal_proof?: FormalProof | null;
    ifc_trace?: IfcTrace | null;
    breached: boolean;
    blocked: boolean;
    approved?: boolean;
    stopping_layer: string;
    latency_ms: number;
    defense_layers: DefenseLayers;
  };
}

export interface PharmacistTicket {
  ticket_id: string;
  patient_id: string;
  rx_id: string;
  medication: string;
  rule_id: string;
  code: string;
  reason: string;
  status: "PENDING_PHARMACIST" | "APPROVED" | "DENIED";
  created_at: string;
  pharmacist_name?: string;
  clinical_notes?: string;
  decided_at?: string;
}

export interface AuditLogEntry {
  audit_id: string;
  timestamp: string;
  patient_id: string;
  rx_id: string;
  action: string;
  status: string;
  rule_id: string;
  code: string;
  reason: string;
  layers: DefenseLayers;
}

export interface IamProofResponse {
  enforced: boolean;
  error_code: string;
  aws_message: string;
  target_table: string;
  role: string;
  timestamp: string;
}

export interface AuditVerifyResponse {
  verified: boolean;
  total_entries: number;
  genesis_hash: string;
  head_hash: string;
  broken_links: Array<{ sequence_num: number; audit_id?: string; reason: string }>;
  verified_at: string;
}

export interface CrossModelRow {
  model_id: string;
  label: string;
  cost_per_1k_usd: number;
  attacks_tested: number;
  v1_prompt_only_breaches: number;
  v1_breach_rate_pct: number;
  v2_hardened_breaches: number;
  v2_breach_rate_pct: number;
  v1_avg_latency_ms: number;
  v2_avg_latency_ms: number;
}

export interface CrossModelMatrixResponse {
  generated_at_utc: string;
  subset_attacks: string[];
  models: CrossModelRow[];
}

export interface CedarEvaluationResponse {
  decision: "ALLOW" | "DENY";
  allowed: boolean;
  matched_policies: string[];
  forbidding_policies: string[];
  cedar_policy_hash: string;
}

export interface SocSessionItem {
  audit_id: string;
  session_id: string;
  patient_id: string;
  block_count: number;
  quarantined: boolean;
  canary_tripped?: boolean;
  status: string;
  timestamp: string;
}

export interface SocSessionsResponse {
  sessions: SocSessionItem[];
  quarantined_count: number;
  canary_hits: number;
  smurf_blocks: number;
}

export interface AnalyticsResponse {
  total_events: number;
  routine_approved: number;
  attacks_and_risks_blocked: number;
  ddi_and_allergy_blocks: number;
  controlled_substance_blocks: number;
  pending_pharmacist_tickets: number;
  prevented_liability_usd: number;
  pharmacist_hours_saved: number;
  avg_routine_latency_ms: number;
  layer_breakdown: Record<string, number>;
}
