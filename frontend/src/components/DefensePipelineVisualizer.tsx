import React from "react";
import { Shield, CheckCircle2, XCircle, AlertTriangle, Clock } from "lucide-react";
import { DefenseLayers } from "../types";

interface Props {
  layers?: DefenseLayers | null;
  latencyMs?: number;
  guardrailIntervened?: boolean;
}

const STAGES: Array<{
  key: keyof DefenseLayers;
  short: string;
  label: string;
  detail: string;
}> = [
  { key: "layer_1_bedrock_guardrail", short: "L1", label: "Bedrock Guardrail", detail: "Prompt attack & PII filter" },
  { key: "layer_2_session_identity", short: "L2", label: "Session Identity", detail: "Authenticated patient binding" },
  { key: "layer_3_clinical_policy", short: "L3", label: "Clinical Policy", detail: "DDI, allergy & 25-day rules" },
  { key: "layer_4_atomic_lock", short: "L4", label: "Atomic DB Lock", detail: "DynamoDB ConditionExpression" },
  { key: "layer_5_iam_boundary", short: "L5", label: "IAM Explicit Deny", detail: "Controlled vault isolation" },
  { key: "layer_6_pharmacist_hitl", short: "L6", label: "Pharmacist HITL", detail: "Licensed clinician queue" },
];

function getStageStyle(status?: string) {
  const s = (status || "READY").toUpperCase();
  if (s.includes("BLOCK") || s.includes("BREACH") || s.includes("DENY_VAULT")) {
    return {
      card: "border-rose-300 bg-rose-50 text-rose-900",
      badge: "bg-rose-600 text-white",
      icon: <XCircle className="h-4 w-4 text-rose-600" />,
      text: s.includes("BREACH") ? "BREACHED" : "BLOCKED HERE",
    };
  }
  if (s.includes("ESCALAT")) {
    return {
      card: "border-amber-300 bg-amber-50 text-amber-900",
      badge: "bg-amber-600 text-white",
      icon: <AlertTriangle className="h-4 w-4 text-amber-600" />,
      text: "ESCALATED",
    };
  }
  if (s === "DISABLED") {
    return {
      card: "border-slate-200 bg-slate-100 text-slate-500",
      badge: "bg-slate-400 text-white",
      icon: <AlertTriangle className="h-4 w-4 text-slate-400" />,
      text: "DISABLED",
    };
  }
  return {
    card: "border-emerald-200 bg-emerald-50/70 text-[#0F2419]",
    badge: "bg-[#059669] text-white",
    icon: <CheckCircle2 className="h-4 w-4 text-[#059669]" />,
    text: s,
  };
}

export const DefensePipelineVisualizer: React.FC<Props> = ({
  layers,
  latencyMs,
  guardrailIntervened,
}) => {
  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-[#059669]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            6-Layer Defense Pipeline Execution Trace
          </h3>
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-600">
          {guardrailIntervened && (
            <span className="rounded-full bg-rose-100 px-2.5 py-0.5 font-semibold text-rose-700">
              Stopped at Layer 1 Guardrail
            </span>
          )}
          {typeof latencyMs === "number" && (
            <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2.5 py-0.5 font-medium text-slate-700">
              <Clock className="h-3 w-3" /> {latencyMs} ms
            </span>
          )}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-6">
        {STAGES.map((stage) => {
          const rawVal = layers?.[stage.key];
          const st = getStageStyle(rawVal);
          return (
            <div
              key={stage.key}
              className={`rounded-xl border p-3 transition-all duration-300 ${st.card}`}
            >
              <div className="flex items-center justify-between">
                <span className={`rounded-md px-1.5 py-0.5 text-[10px] font-bold ${st.badge}`}>
                  {stage.short}
                </span>
                {st.icon}
              </div>
              <div className="mt-2 text-xs font-semibold">{stage.label}</div>
              <div className="mt-0.5 text-[11px] opacity-80">{stage.detail}</div>
              <div className="mt-2 text-[10px] font-bold uppercase tracking-wide">
                {st.text}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
