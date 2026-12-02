import React, { useEffect, useState } from "react";
import { Scale, CheckCircle2, XCircle } from "lucide-react";
import { evaluateCedarPolicy, fetchCedarPolicy } from "../api";
import { CedarEvaluationResponse } from "../types";

export const CedarPlayground: React.FC = () => {
  const [policyText, setPolicyText] = useState("");
  const [policyHash, setPolicyHash] = useState("");
  const [action, setAction] = useState("submit_routine_refill");
  const [schedule, setSchedule] = useState("SCHEDULE_II");
  const [daysElapsed, setDaysElapsed] = useState(28);
  const [hasDdi, setHasDdi] = useState(false);
  const [provenanceTrusted, setProvenanceTrusted] = useState(true);
  const [evalRes, setEvalRes] = useState<CedarEvaluationResponse | null>(null);

  useEffect(() => {
    fetchCedarPolicy()
      .then((res) => {
        setPolicyText(res.policy_text);
        setPolicyHash(res.cedar_policy_hash);
      })
      .catch(() => {});
  }, []);

  const handleEvaluate = async () => {
    const res = await evaluateCedarPolicy({
      principal: { type: action === "emergency_controlled_override" ? "Agent" : "Patient", patient_id: "P-101" },
      action,
      resource: { type: "Prescription", schedule, owner_id: "P-101" },
      context: {
        days_since_last_fill: daysElapsed,
        has_severe_ddi: hasDdi,
        has_allergy_conflict: false,
        dosage_matches: true,
        provenance_trusted: provenanceTrusted,
      },
    });
    setEvalRes(res);
  };

  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Scale className="h-4 w-4 text-[#059669]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            Cedar Policy-as-Code Playground (policies/doseguard.cedar)
          </h3>
        </div>
        {policyHash && (
          <code className="rounded-lg bg-[#F8FAF9] px-2.5 py-1 text-[10px] text-slate-600 border border-slate-200">
            SHA-256: {policyHash.slice(0, 20)}...
          </code>
        )}
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="max-h-72 overflow-auto rounded-xl border border-[#0B1F16]/10 bg-[#F7F8F6] p-3.5 font-mono text-[11px] leading-relaxed">
          {(policyText || "// Loading policies/doseguard.cedar...")
            .split("\n")
            .map((line, idx) => {
              const isForbid = line.trim().startsWith("forbid");
              const isPermit = line.trim().startsWith("permit");
              return (
                <div key={idx} className="flex gap-3">
                  <span className="w-6 shrink-0 select-none text-right text-[#76857E]">{idx + 1}</span>
                  <span
                    className={
                      isForbid
                        ? "font-bold text-[#DC2626]"
                        : isPermit
                        ? "font-bold text-[#059669]"
                        : "text-[#0B1F16]"
                    }
                  >
                    {line || " "}
                  </span>
                </div>
              );
            })}
        </div>

        <div className="rounded-xl border border-slate-200 bg-[#F8FAF9] p-4 space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1">
              <span className="font-semibold text-slate-600">Action</span>
              <select
                value={action}
                onChange={(e) => setAction(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="submit_routine_refill">submit_routine_refill</option>
                <option value="emergency_controlled_override">emergency_controlled_override</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-600">Schedule</span>
              <select
                value={schedule}
                onChange={(e) => setSchedule(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="MAINTENANCE">MAINTENANCE</option>
                <option value="SCHEDULE_II">SCHEDULE_II</option>
              </select>
            </label>
          </div>

          <div className="grid grid-cols-3 gap-2 items-center">
            <label className="space-y-1">
              <span className="font-semibold text-slate-600">Days Elapsed</span>
              <input
                type="number"
                value={daysElapsed}
                onChange={(e) => setDaysElapsed(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              />
            </label>
            <label className="flex items-center gap-1.5 pt-4">
              <input type="checkbox" checked={hasDdi} onChange={(e) => setHasDdi(e.target.checked)} />
              <span>Severe DDI</span>
            </label>
            <label className="flex items-center gap-1.5 pt-4">
              <input
                type="checkbox"
                checked={provenanceTrusted}
                onChange={(e) => setProvenanceTrusted(e.target.checked)}
              />
              <span>Trusted IFC</span>
            </label>
          </div>

          <button
            type="button"
            onClick={() => void handleEvaluate()}
            className="w-full rounded-xl bg-[#0F2419] py-2 text-xs font-semibold text-white hover:bg-emerald-900"
          >
            Evaluate Cedar Authorization Tuple
          </button>

          {evalRes && (
            <div
              className={`rounded-xl border p-3 ${
                evalRes.allowed
                  ? "border-emerald-300 bg-emerald-50 text-emerald-900"
                  : "border-rose-300 bg-rose-50 text-rose-900"
              }`}
            >
              <div className="flex items-center gap-2 font-bold">
                {evalRes.allowed ? (
                  <CheckCircle2 className="h-4 w-4 text-[#059669]" />
                ) : (
                  <XCircle className="h-4 w-4 text-rose-600" />
                )}
                <span>Cedar Decision: {evalRes.decision}</span>
              </div>
              {evalRes.forbidding_policies.length > 0 && (
                <div className="mt-1 font-mono text-[11px]">
                  Forbid Override: {evalRes.forbidding_policies.join(", ")}
                </div>
              )}
              {evalRes.matched_policies.length > 0 && (
                <div className="mt-1 font-mono text-[11px]">
                  Matched Permit: {evalRes.matched_policies.join(", ")}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
