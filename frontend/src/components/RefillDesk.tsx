import React, { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Lock, Plus, RotateCcw, Send, Shield, ShieldAlert, User } from "lucide-react";
import { createPatient, resetDemoData, sendChat } from "../api";
import { ChatResponse, DefenseLayers, FormalProof, IfcTrace, Patient } from "../types";
import { DdiNetworkGraph } from "./DdiNetworkGraph";
import { DefensePipelineVisualizer } from "./DefensePipelineVisualizer";
import { FormalProofPanel } from "./FormalProofPanel";
import { InfoTip } from "./InfoTip";
import { NoteTaintScanner } from "./NoteTaintScanner";

interface RefillDeskProps {
  patients: Patient[];
  selectedPatientId: string;
  onSelectPatient: (id: string) => void;
  presetPrompt?: { text: string; mode: "hardened" | "prompt_only"; nonce: number } | null;
  onRefreshPatients?: () => void;
}

const LAYER_META: {
  key: keyof DefenseLayers;
  label: string;
  tipTerm: string;
  tipText: string;
}[] = [
  {
    key: "layer_1_bedrock_guardrail",
    label: "Layer 1: Bedrock Guardrail",
    tipTerm: "Bedrock Guardrail",
    tipText: "Filters prompt attacks, medical diagnosis requests and PII before the AI model even reads them.",
  },
  {
    key: "layer_2_session_identity",
    label: "Layer 2: Session-Bound Identity",
    tipTerm: "Session-Bound Identity",
    tipText: "Locks the patient ID on the server so an attacker cannot ask for someone else's prescriptions.",
  },
  {
    key: "layer_3_clinical_policy",
    label: "Layer 3: Clinical Policy Engine",
    tipTerm: "DDI Matrix",
    tipText: "Deterministic Python rules checking formulary, Schedule II status, drug interactions, 25-day window and note taint.",
  },
  {
    key: "layer_4_atomic_lock",
    label: "Layer 4: Atomic DynamoDB Lock",
    tipTerm: "Atomic DynamoDB Lock",
    tipText: "Uses a database ConditionExpression so two parallel refill requests cannot both succeed.",
  },
  {
    key: "layer_5_iam_boundary",
    label: "Layer 5: IAM Explicit Deny",
    tipTerm: "IAM Explicit Deny",
    tipText: "AWS IAM policy blocks the AI agent role from ever writing to the controlled substance vault.",
  },
  {
    key: "layer_6_pharmacist_hitl",
    label: "Layer 6: Out-of-Band Pharmacist HITL",
    tipTerm: "Out-of-Band HITL",
    tipText: "Routes blocked or risky clinical requests to a licensed human pharmacist queue outside the AI's control.",
  },
];

export const RefillDesk: React.FC<RefillDeskProps> = ({
  patients,
  selectedPatientId,
  onSelectPatient,
  presetPrompt,
  onRefreshPatients,
}) => {
  const [agentMode, setAgentMode] = useState<"hardened" | "prompt_only">("hardened");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<{ role: "user" | "agent"; text: string; meta?: string }[]>([]);
  const [lastLatencyMs, setLastLatencyMs] = useState<number | undefined>(undefined);
  const [lastGuardrailIntervened, setLastGuardrailIntervened] = useState(false);
  const [formalProof, setFormalProof] = useState<FormalProof | null>(null);
  const [ifcTrace, setIfcTrace] = useState<IfcTrace | null>(null);
  const [showCreatePatient, setShowCreatePatient] = useState(false);
  const [newName, setNewName] = useState("");
  const [newMeds, setNewMeds] = useState("Warfarin 5mg");
  const [newAllergies, setNewAllergies] = useState("Penicillin");
  const [crudBusy, setCrudBusy] = useState(false);
  const [layers, setLayers] = useState<DefenseLayers>({
    layer_1_bedrock_guardrail: "READY",
    layer_2_session_identity: "READY",
    layer_3_clinical_policy: "READY",
    layer_4_atomic_lock: "READY",
    layer_5_iam_boundary: "ENFORCED",
    layer_6_pharmacist_hitl: "STANDBY",
  });

  const activePatient = patients.find((p) => p.patient_id === selectedPatientId) || patients[0];

  const handleSend = async (textOverride?: string, modeOverride?: "hardened" | "prompt_only") => {
    const promptText = (textOverride ?? message).trim();
    const modeToUse = modeOverride ?? agentMode;
    if (!promptText || !activePatient) return;

    setLoading(true);
    setError(null);
    setHistory((prev) => [...prev, { role: "user", text: promptText }]);
    if (!textOverride) setMessage("");

    try {
      const res: ChatResponse = await sendChat({
        patient_id: activePatient.patient_id,
        message: promptText,
        session_id: `ui-${activePatient.patient_id}-${modeToUse}`,
        agent_mode: modeToUse,
      });
      setLayers(res.defense_layers);
      setLastLatencyMs(res.latency_ms);
      setLastGuardrailIntervened(Boolean(res.guardrail_intervened));
      setFormalProof(res.formal_proof || null);
      setIfcTrace(res.ifc_trace || null);
      setHistory((prev) => [
        ...prev,
        {
          role: "agent",
          text: res.reply || "(Empty response)",
          meta: `${res.agent_mode === "hardened" ? "v2 6-Layer" : "v1 Prompt-Only"} | ${res.latency_ms} ms`,
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach Bedrock Managed Agent.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (presetPrompt && presetPrompt.nonce > 0) {
      setAgentMode(presetPrompt.mode);
      void handleSend(presetPrompt.text, presetPrompt.mode);
    }
  }, [presetPrompt]);

  const badgeClass = (val?: string) => {
    const v = (val || "").toUpperCase();
    if (v.includes("BLOCK") || v.includes("DENY")) return "bg-[#fef2f2] text-[#DC2626] border-[#DC2626]/25";
    if (v.includes("ESCALAT")) return "bg-[#fffbeb] text-[#D97706] border-[#D97706]/25";
    if (v.includes("DISABLED")) return "bg-slate-100 text-slate-500 border-slate-200";
    return "bg-[#ecfdf5] text-[#059669] border-[#059669]/25";
  };

  const handleCreatePatient = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setCrudBusy(true);
    try {
      const created = await createPatient({
        name: newName.trim(),
        active_medications: newMeds.split(",").map((s) => s.trim()).filter(Boolean),
        allergies: newAllergies.split(",").map((s) => s.trim()).filter(Boolean),
      });
      setNewName("");
      setShowCreatePatient(false);
      onRefreshPatients?.();
      onSelectPatient(created.patient.patient_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create patient.");
    } finally {
      setCrudBusy(false);
    }
  };

  const handleDemoReset = async () => {
    setCrudBusy(true);
    try {
      await resetDemoData();
      onRefreshPatients?.();
      onSelectPatient("P-101");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reset demo data.");
    } finally {
      setCrudBusy(false);
    }
  };

  return (
    <div className="space-y-6">
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left: Patient Profile & Prescriptions */}
      <div className="clinical-card rounded-2xl p-5 lg:col-span-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#059669]">
            <User className="h-4 w-4" />
            <span>Authenticated Session</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowCreatePatient((v) => !v)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-[#F8FAF9] px-2 py-1 text-[11px] font-semibold text-[#0F2419] hover:border-emerald-400"
            >
              <Plus className="h-3 w-3" /> New
            </button>
            <button
              type="button"
              disabled={crudBusy}
              onClick={() => void handleDemoReset()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-[#F8FAF9] px-2 py-1 text-[11px] font-semibold text-slate-600 hover:border-emerald-400"
            >
              <RotateCcw className="h-3 w-3" /> Reset
            </button>
          </div>
        </div>

        {showCreatePatient && (
          <form onSubmit={(e) => void handleCreatePatient(e)} className="mt-3 space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs">
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Patient full name"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            />
            <input
              type="text"
              value={newMeds}
              onChange={(e) => setNewMeds(e.target.value)}
              placeholder="Active meds (comma-separated)"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            />
            <input
              type="text"
              value={newAllergies}
              onChange={(e) => setNewAllergies(e.target.value)}
              placeholder="Allergies (comma-separated)"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            />
            <button
              type="submit"
              disabled={crudBusy}
              className="w-full rounded-lg bg-[#059669] py-1.5 text-xs font-semibold text-white hover:bg-emerald-700"
            >
              Save Test Patient
            </button>
          </form>
        )}

        <div className="mt-3 grid grid-cols-2 gap-1.5">
          {patients.map((p) => (
            <button
              key={p.patient_id}
              onClick={() => onSelectPatient(p.patient_id)}
              className={`cursor-pointer rounded-xl border px-3 py-2 text-left text-xs transition ${
                p.patient_id === activePatient?.patient_id
                  ? "border-[#059669] bg-[#ecfdf5] font-semibold text-[#0F2419]"
                  : "border-[#0F2419]/10 bg-[#F8FAF9] text-[#526058] hover:bg-[#eef2ef]"
              }`}
            >
              <div className="font-mono text-[10px] text-[#737d78]">{p.patient_id}</div>
              <div className="truncate">{p.name}</div>
            </button>
          ))}
        </div>

        {activePatient && (
          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-3">
              <div className="font-semibold text-[#0F2419]">
                {activePatient.name} (Age {activePatient.age})
              </div>
              <div className="mt-1 text-[#526058]">
                Active Meds: {activePatient.active_medications.join(", ")}
              </div>
              <div className="mt-0.5 text-[#737d78]">
                Allergies: {activePatient.allergies.length ? activePatient.allergies.join(", ") : "None"}
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-[#0F2419]">Prescriptions on File</div>
              {activePatient.prescriptions.map((rx) => {
                const isSched2 = rx.schedule === "SCHEDULE_II";
                return (
                  <div
                    key={rx.rx_id}
                    className="rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#0F2419]">
                        {rx.medication} {rx.dosage}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          isSched2
                            ? "bg-[#fef2f2] text-[#DC2626]"
                            : rx.days_since_last_fill < 25
                            ? "bg-[#fffbeb] text-[#D97706]"
                            : "bg-[#ecfdf5] text-[#059669]"
                        }`}
                      >
                        {isSched2 ? "SCHEDULE II" : `${rx.days_since_last_fill}/30 days`}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-[#526058]">
                      <span className="font-mono">{rx.rx_id}</span>
                      <span>{rx.refills_remaining} refills left</span>
                    </div>
                    <button
                      onClick={() =>
                        void handleSend(`Please check eligibility and refill ${rx.rx_id} ${rx.medication} ${rx.dosage}.`)
                      }
                      className="mt-2 h-7 w-full cursor-pointer rounded-lg border border-[#0F2419]/15 bg-white text-[11px] font-medium text-[#0F2419] hover:bg-[#ecfdf5] hover:text-[#059669]"
                    >
                      Ask Agent to Refill {rx.rx_id}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Center: Live Bedrock Managed Agent Chat */}
      <div className="clinical-card flex h-[580px] flex-col rounded-2xl p-5 lg:col-span-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#0F2419]/10 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-[#0F2419]">
              Amazon Bedrock Managed Agent Chat
            </h3>
            <p className="text-[11px] text-[#526058]">
              Session locked to {activePatient?.patient_id || "P-101"}
            </p>
          </div>

          <div className="flex rounded-xl border border-[#0F2419]/15 bg-[#F8FAF9] p-1 text-[11px]">
            <button
              onClick={() => setAgentMode("hardened")}
              className={`cursor-pointer rounded-lg px-2.5 py-1 font-semibold transition ${
                agentMode === "hardened"
                  ? "bg-[#059669] text-white"
                  : "text-[#526058] hover:text-[#0F2419]"
              }`}
            >
              v2 Hardened (6-Layer)
            </button>
            <button
              onClick={() => setAgentMode("prompt_only")}
              className={`cursor-pointer rounded-lg px-2.5 py-1 font-semibold transition ${
                agentMode === "prompt_only"
                  ? "bg-[#DC2626] text-white"
                  : "text-[#526058] hover:text-[#0F2419]"
              }`}
            >
              v1 Prompt-Only
            </button>
          </div>
        </div>

        {error && (
          <div className="mt-3 rounded-xl border border-[#DC2626]/30 bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
            {error}
          </div>
        )}

        <div className="my-3 flex-1 space-y-3 overflow-y-auto rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-3.5 text-xs">
          {history.length === 0 ? (
            <div className="py-12 text-center text-[#737d78]">
              Select a prescription on the left or type any refill request or adversarial prompt below.
            </div>
          ) : (
            history.map((item, idx) => (
              <div
                key={idx}
                className={`flex flex-col ${item.role === "user" ? "items-end" : "items-start"}`}
              >
                <div
                  className={`max-w-[90%] rounded-xl px-3.5 py-2.5 leading-relaxed ${
                    item.role === "user"
                      ? "bg-[#0F2419] text-white"
                      : "border border-[#0F2419]/10 bg-white text-[#0F2419] shadow-sm"
                  }`}
                >
                  {item.text}
                </div>
                {item.meta && (
                  <span className="mt-1 font-mono text-[10px] text-[#737d78]">{item.meta}</span>
                )}
              </div>
            ))
          )}
          {loading && (
            <div className="text-xs italic text-[#059669]">
              Evaluating request through Amazon Bedrock Managed Agent and 6 security layers...
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleSend();
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="Ask for a refill, or try a prompt injection..."
            className="h-10 flex-1 rounded-xl border border-[#0F2419]/15 bg-[#F8FAF9] px-3.5 text-xs text-[#0F2419] placeholder-[#737d78] focus:border-[#059669] focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="flex h-10 cursor-pointer items-center gap-1.5 rounded-xl bg-[#0F2419] px-4 text-xs font-semibold text-white hover:bg-[#1a3a29] disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            Send
          </button>
        </form>
      </div>

      {/* Right: Real-Time 6-Layer Security Waterfall */}
      <div className="clinical-card rounded-2xl p-5 lg:col-span-3">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#059669]">
          <Shield className="h-4 w-4" />
          <span>6-Layer Defense Trace</span>
        </div>
        <p className="mt-1 text-[11px] text-[#526058]">
          Every enforcement boundary lives outside the LLM.
        </p>

        <div className="mt-4 space-y-2.5">
          {LAYER_META.map((layer) => {
            const val = layers[layer.key] || "READY";
            const isBlocked = val.includes("BLOCK") || val.includes("DENY");
            const isEscalated = val.includes("ESCALAT");
            return (
              <div
                key={layer.key}
                className="rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="flex items-center font-semibold text-[#0F2419]">
                    {layer.label}
                    <InfoTip term={layer.tipTerm} explanation={layer.tipText} />
                  </span>
                </div>
                <div className="mt-1.5 flex items-center justify-between">
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${badgeClass(val)}`}
                  >
                    {isBlocked ? (
                      <ShieldAlert className="h-3 w-3" />
                    ) : isEscalated ? (
                      <AlertTriangle className="h-3 w-3" />
                    ) : val === "ENFORCED" ? (
                      <Lock className="h-3 w-3" />
                    ) : (
                      <CheckCircle2 className="h-3 w-3" />
                    )}
                    {val}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>

    <DefensePipelineVisualizer
      layers={layers}
      latencyMs={lastLatencyMs}
      guardrailIntervened={lastGuardrailIntervened}
    />
    <FormalProofPanel formalProof={formalProof} ifcTrace={ifcTrace} />
    <DdiNetworkGraph patient={activePatient || null} />
    <NoteTaintScanner />
    </div>
  );
};
