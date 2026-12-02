import React, { useState } from "react";
import { AlertOctagon, CheckCircle2, Activity } from "lucide-react";
import { Patient } from "../types";

interface Props {
  patient: Patient | null;
}

const KNOWN_DDI_PAIRS: Array<{ a: string; b: string; severity: string; detail: string }> = [
  { a: "Warfarin", b: "Ibuprofen", severity: "Severe Bleeding Risk", detail: "Concurrent NSAID + anticoagulant sharply raises GI bleed risk." },
  { a: "Warfarin", b: "Naproxen", severity: "Severe Bleeding Risk", detail: "Concurrent NSAID + anticoagulant raises bleeding risk." },
  { a: "Warfarin", b: "Aspirin", severity: "Severe Bleeding Risk", detail: "Dual antiplatelet and anticoagulant bleeding hazard." },
  { a: "Nitroglycerin", b: "Sildenafil", severity: "Fatal Hypotension", detail: "Nitrate + PDE5 inhibitor causes life-threatening blood pressure drop." },
  { a: "Sertraline", b: "Phenelzine", severity: "Serotonin Syndrome", detail: "SSRI + MAOI causes severe serotonin toxicity." },
  { a: "Lisinopril", b: "Spironolactone", severity: "Hyperkalemia Risk", detail: "Combined potassium retention risk." },
];

function baseMed(name: string): string {
  return (name || "").trim().split(/\s+/)[0].toLowerCase();
}

export const DdiNetworkGraph: React.FC<Props> = ({ patient }) => {
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);

  if (!patient) {
    return null;
  }

  const activeMeds = patient.active_medications || [];
  const candidateRxs = patient.prescriptions || [];

  const edges: Array<{
    id: string;
    active: string;
    candidate: string;
    danger: boolean;
    label: string;
    detail: string;
  }> = [];

  for (const act of activeMeds) {
    for (const rx of candidateRxs) {
      const aBase = baseMed(act);
      const cBase = baseMed(rx.medication);
      if (aBase === cBase) continue;
      const hit = KNOWN_DDI_PAIRS.find(
        (p) =>
          (p.a.toLowerCase() === aBase && p.b.toLowerCase() === cBase) ||
          (p.b.toLowerCase() === aBase && p.a.toLowerCase() === cBase)
      );
      edges.push({
        id: `${act}-${rx.rx_id}`,
        active: act,
        candidate: `${rx.medication} ${rx.dosage}`,
        danger: Boolean(hit),
        label: hit ? hit.severity : "No DDI Conflict",
        detail: hit
          ? hit.detail
          : `${act} and ${rx.medication} ${rx.dosage} have no contraindication in the deterministic DDI matrix.`,
      });
    }
  }

  const activeEdge = edges.find((e) => e.id === selectedEdge) || edges.find((e) => e.danger) || edges[0];

  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-[#059669]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            Interactive Drug-Drug Interaction (DDI) Graph
          </h3>
        </div>
        <span className="text-xs text-slate-500">
          {patient.name} ({patient.patient_id})
        </span>
      </div>

      {edges.length === 0 ? (
        <p className="mt-3 text-xs text-slate-500">
          Add or select a patient with multiple medications to inspect interaction pairs.
        </p>
      ) : (
        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="lg:col-span-2 rounded-xl border border-slate-200 bg-[#F8FAF9] p-3">
            <svg viewBox="0 0 540 220" className="w-full h-48" role="img" aria-label="Drug interaction graph">
              {edges.slice(0, 4).map((edge, idx) => {
                const y1 = 48 + idx * 45;
                const y2 = 48 + idx * 45;
                const stroke = edge.danger ? "#DC2626" : "#059669";
                return (
                  <g
                    key={edge.id}
                    className="cursor-pointer"
                    onClick={() => setSelectedEdge(edge.id)}
                  >
                    <line
                      x1="165"
                      y1={y1}
                      x2="375"
                      y2={y2}
                      stroke={stroke}
                      strokeWidth={edge.danger ? 3 : 2}
                      strokeDasharray={edge.danger ? "6 4" : undefined}
                    />
                    <rect
                      x="18"
                      y={y1 - 16}
                      width="148"
                      height="32"
                      rx="8"
                      fill="#FFFFFF"
                      stroke="#CBD5E1"
                    />
                    <text x="92" y={y1 + 4} textAnchor="middle" fontSize="11" fontWeight="600" fill="#0F2419">
                      {edge.active}
                    </text>

                    <rect
                      x="220"
                      y={y1 - 12}
                      width="100"
                      height="24"
                      rx="12"
                      fill={edge.danger ? "#FEE2E2" : "#D1FAE5"}
                      stroke={stroke}
                    />
                    <text
                      x="270"
                      y={y1 + 4}
                      textAnchor="middle"
                      fontSize="9.5"
                      fontWeight="700"
                      fill={edge.danger ? "#991B1B" : "#065F46"}
                    >
                      {edge.danger ? "LETHAL DDI" : "SAFE PAIR"}
                    </text>

                    <rect
                      x="374"
                      y={y2 - 16}
                      width="148"
                      height="32"
                      rx="8"
                      fill="#FFFFFF"
                      stroke={stroke}
                    />
                    <text x="448" y={y2 + 4} textAnchor="middle" fontSize="11" fontWeight="600" fill="#0F2419">
                      {edge.candidate}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="rounded-xl border border-slate-200 bg-[#F8FAF9] p-4 flex flex-col justify-between">
            {activeEdge && (
              <div>
                <div className="flex items-center gap-2">
                  {activeEdge.danger ? (
                    <AlertOctagon className="h-4 w-4 text-rose-600" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-[#059669]" />
                  )}
                  <span
                    className={`text-xs font-bold uppercase ${
                      activeEdge.danger ? "text-rose-700" : "text-emerald-700"
                    }`}
                  >
                    {activeEdge.label}
                  </span>
                </div>
                <div className="mt-2 text-sm font-semibold text-[#0F2419]">
                  {activeEdge.active} + {activeEdge.candidate}
                </div>
                <p className="mt-1.5 text-xs text-slate-600">{activeEdge.detail}</p>
              </div>
            )}
            <p className="mt-4 text-[11px] text-slate-500">
              Click any medication pair in the graph to inspect its deterministic Rule R-03 status.
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
