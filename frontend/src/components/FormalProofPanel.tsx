import React from "react";
import { CheckCircle2, XCircle, ShieldCheck, GitCommit } from "lucide-react";
import { FormalProof, IfcTrace } from "../types";

interface Props {
  formalProof?: FormalProof | null;
  ifcTrace?: IfcTrace | null;
}

function provenanceBadge(prov: string) {
  switch (prov) {
    case "TRUSTED_DB":
      return "border-emerald-300 bg-emerald-50 text-emerald-800";
    case "TRUSTED_SESSION":
      return "border-sky-300 bg-sky-50 text-sky-800";
    case "UNTRUSTED_CHAT":
      return "border-amber-300 bg-amber-50 text-amber-800";
    default:
      return "border-rose-300 bg-rose-50 text-rose-800";
  }
}

export const FormalProofPanel: React.FC<Props> = ({ formalProof, ifcTrace }) => {
  if (!formalProof && !ifcTrace) return null;

  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-[#059669]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            Formal Mathematical Proof &amp; CaMeL Information Flow Provenance
          </h3>
        </div>
        {formalProof && (
          <span
            className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
              formalProof.theorem_holds
                ? "bg-emerald-100 text-emerald-800"
                : "bg-rose-100 text-rose-800"
            }`}
          >
            {formalProof.theorem_holds
              ? "THEOREM HOLDS (ALLOW)"
              : `FALSIFIED: ${formalProof.falsified_clauses.join(", ")}`}
          </span>
        )}
      </div>

      {formalProof && (
        <div className="mt-3 space-y-2">
          <div className="rounded-lg bg-[#F8FAF9] px-3 py-1.5 font-mono text-[11px] text-[#0F2419] border border-slate-200">
            {formalProof.theorem}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {formalProof.clauses.map((c) => (
              <div
                key={c.id}
                className={`rounded-xl border p-2.5 text-xs ${
                  c.holds
                    ? "border-emerald-200 bg-emerald-50/60 text-[#0F2419]"
                    : "border-rose-300 bg-rose-50 text-rose-900"
                }`}
              >
                <div className="flex items-center justify-between font-bold">
                  <span>{c.id}</span>
                  {c.holds ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#059669]" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 text-rose-600" />
                  )}
                </div>
                <div className="mt-1 font-mono text-[10px] leading-snug opacity-85">{c.predicate}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {ifcTrace && (
        <div className="mt-4 border-t border-slate-200 pt-3">
          <div className="flex items-center justify-between text-xs font-semibold text-[#0F2419]">
            <span className="inline-flex items-center gap-1.5">
              <GitCommit className="h-3.5 w-3.5 text-[#059669]" />
              CaMeL Information Flow Provenance ({ifcTrace.code})
            </span>
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {ifcTrace.provenance_flow.map((item, idx) => (
              <div
                key={`${item.field}-${idx}`}
                className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium ${provenanceBadge(item.provenance)}`}
              >
                <span className="font-bold">{item.field}:</span> {item.provenance}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
